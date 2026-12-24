// Real compiled C conformance oracle for formal/lean/conformance.py.
// Links the actual shipping firmware modules (entropy.c, signflow.c, feeguard.c,
// seaport.c, permit.c, keystore.c, soft_se.c, policy.c, flashstore.c, slip10.c,
// message.c, fwimage.h) and answers the exact same stdin protocol as lean_oracle.lean,
// mechanically detecting any model drift between IronbondProtocol.lean and C firmware.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bip32.h"
#include "buttons.h"
#include "entropy.h"
#include "eth.h"
#include "feeguard.h"
#include "fwimage.h"
#include "hyperliquid.h"
#include "hw/display.h"
#include "hw/flashstore.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "intent.h"
#include "keystore.h"
#include "message.h"
#include "monero_wallet.h"
#include "permit.h"
#include "policy.h"
#include "pq.h"
#include "review.h"
#include "se.h"
#include "seaport.h"
#include "sha3.h"
#include "signflow.h"
#include "slip10.h"
#include "sol.h"
#include "wallet.h"

// ---- Deterministic hardware shims for the real C firmware ----

static uint32_t g_now_ms = 1000;
static uint64_t g_rng_state = 0x9E3779B97F4A7C15ULL;
static int g_mock_pages = 1;

uint32_t hw_millis(void) { return g_now_ms; }
void hw_delay_ms(uint32_t ms) { g_now_ms += ms; }
bool hw_rng_is_hardware(void) { return true; }
bool hw_device_bind_is_hardware(void) { return true; }
bool hw_test_seed_allowed(void) { return true; }

void hw_rng_fill(void *buf, size_t len)
{
    uint8_t *out = (uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        g_rng_state ^= g_rng_state >> 12;
        g_rng_state ^= g_rng_state << 25;
        g_rng_state ^= g_rng_state >> 27;
        out[i] = (uint8_t)((g_rng_state * 0x2545F4914F6CDD1DULL) >> 56);
    }
}

int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(in[i] ^ 0xA5u ^ (uint8_t)(i * 7));
    return 0;
}

void fault_detected(void)
{
    fprintf(stderr, "FATAL: fault_detected() triggered in lean_c_oracle\n");
    abort();
}

void rng_failed(void)
{
    fprintf(stderr, "FATAL: rng_failed() triggered in lean_c_oracle\n");
    abort();
}

// ---- In-memory KV storage spy (for keystore.c and policy.c) ----

#define KV_MAX 16
#define KV_VAL_MAX 2048
typedef struct {
    bool used;
    char name[32];
    uint8_t val[KV_VAL_MAX];
    size_t len;
} kv_slot_t;

static kv_slot_t g_kv[KV_MAX];
static int g_flash_writes = 0;

static void kv_reset(void)
{
    memset(g_kv, 0, sizeof(g_kv));
    g_flash_writes = 0;
}

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    for (int i = 0; i < KV_MAX; i++) {
        if (g_kv[i].used && strcmp(g_kv[i].name, name) == 0) {
            if (g_kv[i].len > cap)
                return -1;
            memcpy(buf, g_kv[i].val, g_kv[i].len);
            return (int)g_kv[i].len;
        }
    }
    return HW_STORAGE_NOT_FOUND;
}

int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    if (len > KV_VAL_MAX)
        return -1;
    g_flash_writes++;
    int slot = -1;
    for (int i = 0; i < KV_MAX; i++) {
        if (g_kv[i].used && strcmp(g_kv[i].name, name) == 0) {
            slot = i;
            break;
        }
        if (!g_kv[i].used && slot < 0)
            slot = i;
    }
    if (slot < 0)
        return -1;
    g_kv[slot].used = true;
    snprintf(g_kv[slot].name, sizeof(g_kv[slot].name), "%s", name);
    memcpy(g_kv[slot].val, buf, len);
    g_kv[slot].len = len;
    return 0;
}

int hw_storage_erase(const char *name)
{
    for (int i = 0; i < KV_MAX; i++) {
        if (g_kv[i].used && strcmp(g_kv[i].name, name) == 0) {
            g_kv[i].used = false;
            return 0;
        }
    }
    return 0;
}

// ---- Minimal display / review shims for real signflow.c ----

static void disp_noop_rect(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    (void)d; (void)x; (void)y; (void)w; (void)h; (void)c;
}
static void disp_noop_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *p)
{
    (void)d; (void)x; (void)y; (void)w; (void)h; (void)p;
}
static hw_display_t g_disp = {.width = 240, .height = 320, .fill_rect = disp_noop_rect, .blit = disp_noop_blit};

void review_draw_refused(hw_display_t *d, const char *net, const char *why)
{
    (void)d; (void)net; (void)why;
}
void review_draw_warning(hw_display_t *d, const intent_t *in)
{
    (void)d; (void)in;
}
int review_draw_page(hw_display_t *d, const intent_t *in, const char *hint, int page)
{
    (void)d; (void)in; (void)hint; (void)page;
    return g_mock_pages;
}
void review_draw_hold(hw_display_t *d, int permille, risk_t risk)
{
    (void)d; (void)permille; (void)risk;
}

// ---- Flashstore simulated flash device (for fs_init conformance) ----

#define FS_PAGE 512u
#define FS_BANK (2u * FS_PAGE)
static uint8_t g_fs_mem[2u * FS_BANK];

static uint32_t fs_crc32(uint32_t c, const uint8_t *p, size_t n)
{
    c = ~c;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = c >> 1 ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return ~c;
}

static void fs_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void fs_write_hdr_word(uint8_t *dst, uint32_t magic, uint32_t gen)
{
    fs_wr32(dst + 0, magic);
    fs_wr32(dst + 4, gen);
    fs_wr32(dst + 8, ~gen);
    fs_wr32(dst + 12, fs_crc32(0, dst, 12));
}

static int fs_sim_erase(uint32_t off)
{
    if (off % FS_PAGE || off >= sizeof(g_fs_mem))
        return -1;
    memset(g_fs_mem + off, 0xFF, FS_PAGE);
    return 0;
}

static int fs_sim_program(uint32_t off, const uint8_t d[16])
{
    if (off % 16 || off + 16 > sizeof(g_fs_mem))
        return -1;
    memcpy(g_fs_mem + off, d, 16);
    return 0;
}

static const flashstore_dev_t g_fs_dev = {
    .base = g_fs_mem,
    .bank_size = FS_BANK,
    .page_size = FS_PAGE,
    .erase_page = fs_sim_erase,
    .program = fs_sim_program,
    .take_ecc_fault = NULL,
};

// Populate bank b with a marker record ("who" -> byte b) so after fs_init() we can
// read back WHICH bank fs_init() actually selected!
static void fs_build_bank(int b, int status, uint32_t gen)
{
    uint8_t *base = g_fs_mem + (uint32_t)b * FS_BANK;
    memset(base, 0xFF, FS_BANK);
    // Non-virgin sentinel on non-valid banks so neither-valid never triggers virgin auto-format.
    if (status != 2)
        base[FS_BANK - 16] = 0xAA;

    if (status == 2) {  // valid: both primary ("CSFS") + mirror ("CSF2") + valid record "b" -> {b}
        fs_write_hdr_word(base + 0, 0x53465343u, gen);
        fs_write_hdr_word(base + 16, 0x32465343u, gen);
        // Write valid record at offset 32: name="w" (1B), data={b} (1B)
        uint8_t body[16];
        memset(body, 0xFF, sizeof(body));
        body[0] = 'w';
        body[1] = (uint8_t)b;
        uint8_t hdr[16];
        hdr[0] = 0x43;  // REC_MAGIC LE 0x5243
        hdr[1] = 0x52;
        hdr[2] = 1;     // name_len
        hdr[3] = 0;     // flags
        fs_wr32(hdr + 4, 1);  // data_len
        uint32_t c = fs_crc32(0, hdr, 8);
        c = fs_crc32(c, body, 2);
        fs_wr32(hdr + 8, c);
        fs_wr32(hdr + 12, ~c);
        uint8_t commit[16];
        fs_wr32(commit + 0, 0x434D5431u);
        fs_wr32(commit + 4, c);
        fs_wr32(commit + 8, ~c);
        fs_wr32(commit + 12, 0xFFFFFFFFu);
        memcpy(base + 32, hdr, 16);
        memcpy(base + 48, body, 16);
        memcpy(base + 64, commit, 16);
    } else if (status == 1) {  // partialP: primary header only
        fs_write_hdr_word(base + 0, 0x53465343u, gen);
    } else if (status == 3) {  // damagedM: mirror header only (primary damaged)
        fs_write_hdr_word(base + 16, 0x32465343u, gen);
    }
}

// ---- Command handlers ----

static void cmd_consts(void)
{
    printf("guardMs=%u holdWarn=%u holdDanger=%u fwValid=%u diceMin=%u ksAttempts=%u pqOk=0x%08x solOk=0x%08x xmrOk=0x%08x\n",
           500u, (unsigned)HOLD_MS_WARN, (unsigned)HOLD_MS_DANGER, (unsigned)FW_VALID, (unsigned)ENTROPY_MIN_DICE,
           (unsigned)KS_ATTEMPTS, (unsigned)PQ_CHECK_OK, (unsigned)SOL_CHECK_OK, (unsigned)XMR_CHECK_OK);
}

static void cmd_fee(char *args)
{
    unsigned cur = 0;
    unsigned long long fee = 0, sent = 0, warn = 0, danger = 0, refuse = 0;
    if (sscanf(args, "%u %llu %llu %llu %llu %llu", &cur, &fee, &sent, &warn, &danger, &refuse) != 6) {
        printf("ERR_CMD\n");
        return;
    }
    intent_t in;
    intent_init(&in, "TEST", 0, "Send");
    in.risk = (risk_t)cur;
    fee_limits_t lim = {.warn = (uint64_t)warn, .danger = (uint64_t)danger, .refuse = (uint64_t)refuse};
    const char *why = NULL;
    if (fee_guard(&in, (uint64_t)fee, (uint64_t)sent, &lim, "1.0", &why) != 0)
        printf("NONE\n");
    else
        printf("OK %u\n", (unsigned)in.risk);
}

static void cmd_sign(char *args)
{
    unsigned risk = 0, pages = 1, refused = 0, now0 = 0;
    int off = 0;
    if (sscanf(args, "%u %u %u %u%n", &risk, &pages, &refused, &now0, &off) != 4) {
        printf("ERR_CMD\n");
        return;
    }
    g_now_ms = now0;
    g_mock_pages = (int)pages;
    intent_t in;
    intent_init(&in, "TEST", 0, "Sign");
    in.risk = (risk_t)risk;
    signflow_start(&g_disp, refused ? NULL : &in, refused ? "refused" : NULL);

    char *p = args + off;
    bool first = true;
    bool terminal = false;
    flow_result_t term_res = FLOW_ACTIVE;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        char *tok = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (*p)
            *p++ = '\0';
        unsigned t = 0, okP = 0, okH = 0, rej = 0, nxt = 0, prv = 0;
        if (sscanf(tok, "%u,%u,%u,%u,%u,%u", &t, &okP, &okH, &rej, &nxt, &prv) != 6) {
            printf("ERR_CMD\n");
            return;
        }
        g_now_ms = t;
        uint8_t pressed = 0, held = 0;
        if (okP)
            pressed |= BTN_MASK(BTN_APPROVE);
        if (okH)
            held |= BTN_MASK(BTN_APPROVE);
        if (rej)
            pressed |= BTN_MASK(BTN_REJECT);
        if (nxt)
            pressed |= BTN_MASK(BTN_RIGHT);
        if (prv)
            pressed |= BTN_MASK(BTN_LEFT);

        flow_result_t r;
        if (terminal) {
            // Once signflow_tick() returns a terminal decision, host.c exits H_SIGNING;
            // keep reporting the latched terminal verdict to match Lean's sticky .approved/.rejected.
            r = term_res;
        } else {
            r = signflow_tick(pressed, held);
            if (r == FLOW_APPROVED || r == FLOW_REJECTED) {
                terminal = true;
                term_res = r;
            }
        }
        if (!first)
            putchar(',');
        first = false;
        if (r == FLOW_APPROVED) {
            if (signflow_approval() != FLOW_APPROVED) {
                printf("APPROVAL_LATCH_BUG\n");
                return;
            }
            printf("APPROVED");
        } else if (r == FLOW_REJECTED) {
            printf("REJECTED");
        } else {
            printf("ACTIVE");
        }
    }
    putchar('\n');
}

static void fill_trng_sample(uint8_t buf[ENTROPY_SAMPLE_LEN], bool healthy, uint8_t seed)
{
    if (!healthy) {
        memset(buf, seed, ENTROPY_SAMPLE_LEN);  // triggers SP 800-90B RCT failure
        return;
    }
    uint64_t s = 0x123456789ABCDEF0ULL ^ ((uint64_t)seed * 0x9E3779B97F4A7C15ULL);
    for (size_t i = 0; i < ENTROPY_SAMPLE_LEN; i++) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        buf[i] = (uint8_t)((s * 0x2545F4914F6CDD1DULL) >> 56);
    }
}

static void cmd_entropy(char *args)
{
    unsigned mcuOk = 0, tr01Ok = 0, optOk = 0, ateccPres = 0, ateccOk = 0, diceSane = 0;
    char dice_str[1025] = {0};
    if (sscanf(args, "%u %u %u %u %u %u %1024s", &mcuOk, &tr01Ok, &optOk, &ateccPres, &ateccOk, &diceSane, dice_str) != 7) {
        printf("ERR_CMD\n");
        return;
    }
    (void)diceSane;
    const char *dice = strcmp(dice_str, "-") == 0 ? "" : dice_str;

    static uint8_t samples[ENTROPY_MAX_SOURCES][ENTROPY_SAMPLE_LEN];
    fill_trng_sample(samples[0], mcuOk != 0, 0x11);
    fill_trng_sample(samples[1], tr01Ok != 0, 0x22);
    fill_trng_sample(samples[2], optOk != 0, 0x33);
    fill_trng_sample(samples[3], ateccOk != 0, 0x44);

    entropy_source_t srcs[ENTROPY_MAX_SOURCES] = {
        {"mcu", samples[0], ENTROPY_SAMPLE_LEN},
        {"tropic01", samples[1], ENTROPY_SAMPLE_LEN},
        {"optiga", samples[2], ENTROPY_SAMPLE_LEN},
        {"atecc608", samples[3], ENTROPY_SAMPLE_LEN},
    };
    size_t nsrcs = ateccPres ? 4 : 3;
    uint8_t dev[32], ent[32];
    entropy_err_t e = entropy_dice_sanity(dice);
    if (e == ENTROPY_OK)
        e = entropy_device(srcs, nsrcs, dev);
    if (e == ENTROPY_OK)
        e = entropy_final(dev, dice, ent);
    hw_zeroize(dev, sizeof(dev));
    hw_zeroize(ent, sizeof(ent));
    printf("%s\n", e == ENTROPY_OK ? "OK" : "NONE");
}

static void cmd_seaport(char *args)
{
    unsigned offOk = 0, cond = 0, zhZero = 0, nOff = 0, paid = 0, longL = 0;
    if (sscanf(args, "%u %u %u %u %u %u", &offOk, &cond, &zhZero, &nOff, &paid, &longL) != 6) {
        printf("ERR_CMD\n");
        return;
    }
    static const uint8_t OPENSEA_CK[32] = {0x00, 0x00, 0x00, 0x7b, 0x02, 0x23, 0x00, 0x91, 0xa7, 0xed, 0x01,
                                           0x23, 0x00, 0x72, 0xf7, 0x00, 0x6a, 0x00, 0x4d, 0x60, 0xa8, 0xd4,
                                           0xe7, 0x1d, 0x59, 0x9b, 0x81, 0x04, 0x25, 0x0f, 0x00, 0x00};
    uint8_t signer[20];
    memset(signer, 0x42, sizeof(signer));
    seaport_order_t o;
    memset(&o, 0, sizeof(o));
    o.chain_id = 1;
    memcpy(o.offerer, signer, 20);
    if (!offOk)
        o.offerer[0] ^= 0xFF;
    o.order_type = 0;
    o.start_time = 1700000000ULL;
    o.end_time = longL ? (1700000000ULL + 120ULL * 86400ULL) : (1700000000ULL + 7ULL * 86400ULL);
    if (!zhZero)
        o.zone_hash[31] = 1;
    if (cond == 1)
        memcpy(o.conduit_key, OPENSEA_CK, 32);
    else if (cond == 2)
        o.conduit_key[0] = 0xDE;
    o.n_offer = (uint8_t)nOff;
    if (o.n_offer > 0 && o.n_offer <= SEAPORT_MAX_OFFER) {
        for (uint8_t i = 0; i < o.n_offer; i++) {
            o.offer[i].item_type = SEAPORT_ERC721;
            memset(o.offer[i].token, 0x77 + i, 20);
            o.offer[i].identifier[31] = 1;
            o.offer[i].start_amount[31] = 1;
            o.offer[i].end_amount[31] = 1;
        }
    }
    if (paid) {
        o.n_consid = 1;
        o.consideration[0].item_type = SEAPORT_NATIVE;
        o.consideration[0].start_amount[24] = 1;  // non-zero ETH
        o.consideration[0].end_amount[24] = 1;
        memcpy(o.consideration[0].recipient, signer, 20);
    } else {
        o.n_consid = 0;
    }
    intent_t in;
    const char *why = NULL;
    if (seaport_intent(&o, signer, &in, &why) != 0)
        printf("NONE\n");
    else
        printf("OK %u\n", (unsigned)in.risk);
}

static void cmd_permit(char *args)
{
    unsigned kind = 0, chOk = 0, tokOk = 0, ownOk = 0, p2Ok = 0, unlim = 0, longL = 0;
    if (sscanf(args, "%u %u %u %u %u %u %u", &kind, &chOk, &tokOk, &ownOk, &p2Ok, &unlim, &longL) != 7) {
        printf("ERR_CMD\n");
        return;
    }
    uint8_t signer[20], usdc[20];
    memset(signer, 0x33, sizeof(signer));
    eth_parse_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", usdc);

    permit_t p;
    memset(&p, 0, sizeof(p));
    p.kind = kind == 0 ? PERMIT_EIP2612 : kind == 1 ? PERMIT2_SINGLE : (permit_kind_t)99;
    p.chain_id = chOk ? 1 : 999999;
    memcpy(p.token, usdc, 20);
    if (!tokOk)
        p.token[0] ^= 0xFF;
    snprintf(p.domain_name, sizeof(p.domain_name), "USD Coin");
    snprintf(p.domain_version, sizeof(p.domain_version), "2");
    memcpy(p.owner, signer, 20);
    if (!ownOk)
        p.owner[0] ^= 0xFF;
    memset(p.spender, 0x55, 20);
    if (unlim) {
        if (kind == 1)
            memset(p.value + 12, 0xFF, 20);  // uint160 max
        else
            memset(p.value, 0xFF, 32);       // uint256 max
    } else {
        p.value[31] = 100;
    }
    if (kind == 1 && !p2Ok)
        p.value[0] = 1;  // overflows uint160
    if (kind == 1) {
        p.deadline = 1700003600ULL;
        p.expiration = longL ? (p.deadline + 400ULL * 86400ULL) : (p.deadline + 3600ULL);
    } else {
        p.deadline = longL ? 4102444801ULL : 1700003600ULL;  // > year 2100 = long-lived for clockless EIP-2612
        p.expiration = 0;
    }

    intent_t in;
    const char *why = NULL;
    if (permit_intent(&p, signer, &in, &why) != 0)
        printf("NONE\n");
    else
        printf("OK %u\n", (unsigned)in.risk);
}

static void cmd_ks(char *args)
{
    unsigned att = 0, wiped = 0, true_pin = 0;
    int off = 0;
    if (sscanf(args, "%u %u %u%n", &att, &wiped, &true_pin, &off) != 3) {
        printf("ERR_CMD\n");
        return;
    }
    kv_reset();
    for (int i = 0; i < SE_COUNT; i++)
        se_wipe(i);
    char pin_str[16];
    snprintf(pin_str, sizeof(pin_str), "%06u", true_pin);
    ks_secret_t sec;
    memset(&sec, 0, sizeof(sec));
    sec.entropy_len = 32;
    for (int i = 0; i < 32; i++)
        sec.entropy[i] = (uint8_t)(0x10 + i);
    if (keystore_setup(pin_str, &sec) != KS_OK) {
        printf("SETUP_FAIL\n");
        return;
    }
    // Burn down attempts to match initial `att` (or wipe if `wiped`)
    unsigned to_burn = wiped ? KS_ATTEMPTS : (KS_ATTEMPTS - att);
    for (unsigned i = 0; i < to_burn; i++) {
        ks_secret_t tmp;
        int left = 0;
        (void)keystore_unlock("999999", &tmp, &left);
    }

    char *p = args + off;
    bool first = true;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        char *tok = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (*p)
            *p++ = '\0';
        unsigned guess = (unsigned)strtoul(tok, NULL, 10);
        char g_str[16];
        snprintf(g_str, sizeof(g_str), "%06u", guess);
        ks_secret_t out;
        int left = 0;
        ks_rc_t rc = keystore_unlock(g_str, &out, &left);
        int ok = (rc == KS_OK) ? 1 : 0;
        int now_wiped = (!keystore_exists() || rc == KS_WIPED || rc == KS_NO_SEED) ? 1 : 0;
        int rem = now_wiped ? 0 : keystore_attempts_left();
        if (!first)
            putchar(',');
        first = false;
        printf("%d:%d:%d", ok, rem, now_wiped);
    }
    putchar('\n');
}

static void cmd_vault(char *args)
{
    unsigned pend = 0, blob = 0, att = 0, pinOk = 0;
    if (sscanf(args, "%u %u %u %u", &pend, &blob, &att, &pinOk) != 4) {
        printf("ERR_CMD\n");
        return;
    }
    kv_reset();
    for (int i = 0; i < SE_COUNT; i++)
        se_wipe(i);
    if (blob) {
        ks_secret_t sec;
        memset(&sec, 0, sizeof(sec));
        sec.entropy_len = 32;
        for (int i = 0; i < 32; i++)
            sec.entropy[i] = (uint8_t)(0x20 + i);
        if (keystore_setup("123456", &sec) != KS_OK) {
            printf("SETUP_FAIL\n");
            return;
        }
        for (unsigned i = 0; i < KS_ATTEMPTS - att; i++) {
            ks_secret_t tmp;
            int l = 0;
            (void)keystore_unlock("999999", &tmp, &l);
        }
    }
    if (pend) {
        uint8_t marker[1] = {1};
        (void)hw_storage_write("ks_pend", marker, sizeof(marker));
    }
    ks_secret_t out;
    int left = 0;
    ks_rc_t rc = keystore_unlock(pinOk ? "123456" : "000000", &out, &left);
    int rem = blob ? keystore_attempts_left() : (int)att;
    if (rem < 0)
        rem = 0;
    const char *rc_s = rc == KS_OK            ? "OK"
                     : rc == KS_WRONG_PIN     ? "WRONG_PIN"
                     : rc == KS_WIPED         ? "WIPED"
                     : rc == KS_INTERRUPTED   ? "INTERRUPTED"
                                              : "ERROR";
    printf("%s %d\n", rc_s, rem);
}

static void cmd_policy(char *args)
{
    unsigned hasPass = 0, nWrites = 0;
    if (sscanf(args, "%u %u", &hasPass, &nWrites) != 2) {
        printf("ERR_CMD\n");
        return;
    }
    kv_reset();
    wallet_use_test_seed();
    policy_clear_ram();
    if (wallet_set_passphrase(hasPass ? "lean-conformance-pass" : "") != 0) {
        printf("PASS_FAIL\n");
        return;
    }
    g_flash_writes = 0;
    int ram_recorded = 0;
    for (unsigned i = 0; i < nWrites; i++) {
        intent_t in;
        memset(&in, 0, sizeof(in));
        in.has_recipient = 1;
        in.recipient[0] = (uint8_t)(i + 1);
        in.recipient[19] = (uint8_t)(0xA0 + i);
        if (policy_record(&in) == 0 && hasPass) {
            int uses = 0;
            uint8_t sim[20];
            if (policy_recipient(in.recipient, &uses, sim) == RECIPIENT_KNOWN)
                ram_recorded++;
        }
    }
    printf("%d %d\n", g_flash_writes, ram_recorded);
    policy_clear_ram();
    (void)wallet_set_passphrase("");
}

static void cmd_flash(char *args)
{
    unsigned s0 = 0, s1 = 0, g0 = 0, g1 = 0;
    if (sscanf(args, "%u %u %u %u", &s0, &s1, &g0, &g1) != 4) {
        printf("ERR_CMD\n");
        return;
    }
    fs_build_bank(0, (int)s0, g0);
    fs_build_bank(1, (int)s1, g1);
    if (fs_init(&g_fs_dev) != 0) {
        printf("NONE\n");
        return;
    }
    uint8_t who = 0xFF;
    if (fs_read("w", &who, 1) != 1 || (who != 0 && who != 1)) {
        printf("NONE\n");
        return;
    }
    printf("BANK %u\n", (unsigned)who);
}

static void cmd_slip10(char *args)
{
    uint32_t path[8];
    size_t n = 0;
    char *p = args;
    while (*p && n < 8) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        char *tok = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (*p)
            *p++ = '\0';
        if (strcmp(tok, "-") == 0)
            continue;
        unsigned h = (unsigned)strtoul(tok, NULL, 10);
        path[n] = (uint32_t)n | (h ? BIP32_HARDENED : 0u);
        n++;
    }
    uint8_t seed[64], key[32], chain[32];
    memset(seed, 0x5A, sizeof(seed));
    int rc = slip10_ed25519_derive(seed, sizeof(seed), path, n, key, chain);
    printf("%s\n", rc == 0 ? "OK" : "ERR");
}

static void cmd_msg(char *args)
{
    unsigned printable = 0, bareHex40 = 0;
    if (sscanf(args, "%u %u", &printable, &bareHex40) != 2) {
        printf("ERR_CMD\n");
        return;
    }
    uint8_t buf[64];
    size_t len = 0;
    if (!printable) {
        memcpy(buf, "hello\x01world", 11);
        len = 11;
    } else if (bareHex40) {
        memcpy(buf, "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd", 64);
        len = 64;
    } else {
        memcpy(buf, "Hello from Lean conformance check!", 34);
        len = 34;
    }
    intent_t in;
    const char *why = NULL;
    int rc = msg_intent(buf, len, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94", &in, &why);
    printf("%s\n", rc == 0 ? "OK" : "ERR");
}

static void cmd_hlspot(char *args)
{
    unsigned isMain = 0, sup = 0;
    char canonS[16] = {0};
    if (sscanf(args, "%u %15s %u", &isMain, canonS, &sup) != 3) {
        printf("ERR_CMD\n");
        return;
    }
    // Token IDs: 0 = Mainnet USDC, 1 = Mainnet HYPE, 2 = Mainnet PURR, "-" = unknown ID
    // Names:     0 = USDC, 1 = HYPE, 2 = PURR, 3 = MEME (non-canonical)
    static const char *const IDS[3] = {
        "0x6d1e7cde53ba9467b783cb7c530ce054",  // USDC
        "0x0d01dc56dcaaca66ad901c959b4011ec",  // HYPE
        "0xc1fb593aeffbeb02f85e0308e9956a90",  // PURR
    };
    static const char *const NAMES[4] = {"USDC", "HYPE", "PURR", "MEME"};
    const char *id = strcmp(canonS, "-") == 0 ? "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                              : IDS[strtoul(canonS, NULL, 10) % 3];
    const char *nm = NAMES[sup % 4];
    hl_action_t a;
    memset(&a, 0, sizeof(a));
    a.kind = HL_SPOT_SEND;
    a.mainnet = isMain != 0;
    a.signature_chain_id = 42161;
    a.time_or_nonce = 1700000000000ULL;
    snprintf(a.destination, sizeof(a.destination), "0x7a16ff8270133f063aab6c9977183d9e72835428");
    snprintf(a.amount, sizeof(a.amount), "10");
    snprintf(a.token, sizeof(a.token), "%s:%s", nm, id);
    const char *why = NULL;
    printf("%s\n", hl_validate(&a, &why) == 0 ? "OK" : "ERR");
}

static void cmd_xmrpath(char *args)
{
    unsigned n = 0;
    unsigned long p0 = 0, p1 = 0, p2 = 0;
    if (sscanf(args, "%u %lu %lu %lu", &n, &p0, &p1, &p2) != 4 || n > 5u) {
        printf("ERR_CMD\n");
        return;
    }
    uint32_t path[5] = {(uint32_t)p0, (uint32_t)p1, (uint32_t)p2, 0u, 0u};
    printf("%s\n", wallet_xmr_path_ok(path, n) ? "OK" : "ERR");
}

static void cmd_xmraddr(char *args)
{
    unsigned pfx = 0, raw_len = 0, chk_ok = 0, pts_ok = 0;
    if (sscanf(args, "%u %u %u %u", &pfx, &raw_len, &chk_ok, &pts_ok) != 4 || raw_len < 65u || raw_len > 77u) {
        printf("ERR_CMD\n");
        return;
    }
    wallet_use_test_seed();
    const uint32_t H = BIP32_HARDENED;
    const uint32_t path[3] = {44u | H, 128u | H, 0u | H};
    uint8_t sp[32], vp[32];
    if (xmr_public_keys(path, 3, 0, 0, sp, vp) != 0) {
        printf("ERR_KEY\n");
        return;
    }
    uint8_t raw[77], h[32];
    memset(raw, 0, sizeof(raw));
    raw[0] = (uint8_t)pfx;
    if (pts_ok) {
        memcpy(raw + 1, sp, 32);
        memcpy(raw + 33, vp, 32);
    } else {
        // Ed25519 identity / small-order point {1, 0, ...}: MUST be rejected by xmr_valid_prime_order_point().
        raw[1] = 1;
        raw[33] = 1;
    }
    keccak_256(raw, raw_len - 4u, h);
    memcpy(raw + raw_len - 4u, h, 4);
    if (!chk_ok)
        raw[raw_len - 1u] ^= 0xFFu;
    char encoded[112];
    if (xmr_base58_encode(raw, raw_len, encoded, sizeof(encoded)) != 0) {
        printf("NONE\n");
        return;
    }
    xmr_addr_t out;
    if (xmr_address_decode(encoded, &out) != 0) {
        printf("NONE\n");
    } else if (out.kind == XMR_ADDR_STANDARD) {
        printf("STD\n");
    } else if (out.kind == XMR_ADDR_SUBADDRESS) {
        printf("SUB\n");
    } else if (out.kind == XMR_ADDR_INTEGRATED) {
        printf("INT\n");
    } else {
        printf("NONE\n");
    }
}

int main(void)
{
    char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (n == 0)
            continue;
        if (strcmp(line, "QUIT") == 0)
            break;
        if (strcmp(line, "CONSTS") == 0)
            cmd_consts();
        else if (strncmp(line, "FEE ", 4) == 0)
            cmd_fee(line + 4);
        else if (strncmp(line, "SIGN ", 5) == 0)
            cmd_sign(line + 5);
        else if (strncmp(line, "ENTROPY ", 8) == 0)
            cmd_entropy(line + 8);
        else if (strncmp(line, "SEAPORT ", 8) == 0)
            cmd_seaport(line + 8);
        else if (strncmp(line, "PERMIT ", 7) == 0)
            cmd_permit(line + 7);
        else if (strncmp(line, "KS ", 3) == 0)
            cmd_ks(line + 3);
        else if (strncmp(line, "VAULT ", 6) == 0)
            cmd_vault(line + 6);
        else if (strncmp(line, "POLICY ", 7) == 0)
            cmd_policy(line + 7);
        else if (strncmp(line, "FLASH ", 6) == 0)
            cmd_flash(line + 6);
        else if (strncmp(line, "SLIP10", 6) == 0)
            cmd_slip10(line + 6);
        else if (strncmp(line, "MSG ", 4) == 0)
            cmd_msg(line + 4);
        else if (strncmp(line, "HLSPOT ", 7) == 0)
            cmd_hlspot(line + 7);
        else if (strncmp(line, "XMRPATH ", 8) == 0)
            cmd_xmrpath(line + 8);
        else if (strncmp(line, "XMRADDR ", 8) == 0)
            cmd_xmraddr(line + 8);
        else
            printf("ERR_CMD\n");
        fflush(stdout);
    }
    return 0;
}
