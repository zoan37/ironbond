#include "app.h"

#include <stdio.h>

#include "buttons.h"
#include "gfx.h"
#include "hw/hw.h"
#include "bip32.h"
#include "bip39.h"
#include "entropy.h"
#include "eth.h"
#include "review.h"
#include "wallet.h"

#define ATECC608_ADDR 0x60

enum { PAGE_STATUS, PAGE_ADDRESS, PAGE_HL_WITHDRAW, PAGE_ETH_SEND, PAGE__COUNT };

// The standard public BIP39 test mnemonic. Anyone can derive its keys, and
// bots sweep its addresses: it exists to check derivation, never to hold funds.
static const char TEST_MNEMONIC[] =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
static const char ETH_PATH[] = "m/44'/60'/0'/0/0";
static char test_address[ETH_ADDR_STR];
static char selftest_msg[32];
static int selftest_rc = -1;

static hw_display_t *disp;
static int page;
static uint8_t shown_held = 0xFF;

static const review_field_t hl_fields[] = {
    {"Amount", "250.00 USDC", 0},
    {"Destination", "0x7a16fF8270133F063aAb6C9977183D9e72835428", 1},
    {"Fee", "1.00 USDC", 0},
    {"Signer", "m/44'/60'/0'/0/0", 0},
};
static const review_t hl_withdraw = {
    "HYPERLIQUID", HW_RGB(80, 230, 200), "Withdraw", hl_fields, sizeof(hl_fields) / sizeof(hl_fields[0]), NULL,
};

static const review_field_t eth_fields[] = {
    {"Amount", "0.0500 ETH", 0},
    {"To", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", 1},
    {"Max fee", "0.00042 ETH", 0},
    {"Chain ID", "1", 0},
};
static const review_t eth_send = {
    "ETHEREUM", HW_RGB(140, 150, 255), "Send", eth_fields, sizeof(eth_fields) / sizeof(eth_fields[0]), NULL,
};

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
    uint8_t rnd[8];
    int y = 50;

    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, C_RED);
    gfx_text_centered(disp, 4, "DEV BOARD", 2, C_WHITE, C_RED);
    gfx_text_centered(disp, y, "Throwaway seeds only", 1, C_AMBER, C_BLACK);
    y += 28;

    snprintf(line, sizeof(line), "Port     %s", hw_port_name());
    gfx_text(disp, 8, y, line, 1, C_WHITE, C_BLACK), y += 18;
    snprintf(line, sizeof(line), "Display  %ux%u", disp->width, disp->height);
    gfx_text(disp, 8, y, line, 1, C_WHITE, C_BLACK), y += 18;
    gfx_text(disp, 8, y, "Selftest", 1, C_WHITE, C_BLACK);
    gfx_text(disp, 8 + 9 * 8, y, selftest_msg, 1, selftest_rc == 0 ? C_GREEN : C_RED, C_BLACK), y += 18;

    bool se2 = hw_i2c_probe(HW_I2C_SE2, ATECC608_ADDR);
    gfx_text(disp, 8, y, "SE1      TROPIC01", 1, C_WHITE, C_BLACK);
    gfx_text(disp, 8 + 18 * 8, y, "--", 1, C_GREY, C_BLACK), y += 18;
    gfx_text(disp, 8, y, "SE2      ATECC608", 1, C_WHITE, C_BLACK);
    gfx_text(disp, 8 + 18 * 8, y, se2 ? "found" : "absent", 1, se2 ? C_GREEN : C_GREY, C_BLACK), y += 26;

    static uint8_t sample[ENTROPY_SAMPLE_LEN];
    hw_rng_fill(sample, sizeof(sample));
    entropy_err_t health = entropy_health_check(sample, sizeof(sample));
    hw_zeroize(sample, sizeof(sample));
    gfx_text(disp, 8, y, "TRNG", 1, C_GREY, C_BLACK);
    if (!hw_rng_is_hardware())
        gfx_text(disp, 8 + 9 * 8, y, "SIMULATED", 1, C_AMBER, C_BLACK);
    else
        gfx_text(disp, 8 + 9 * 8, y, health == ENTROPY_OK ? "health ok" : entropy_strerror(health), 1,
                 health == ENTROPY_OK ? C_GREEN : C_RED, C_BLACK);
    y += 18;
    hw_rng_fill(rnd, sizeof(rnd));
    for (int i = 0; i < 8; i++)
        snprintf(line + 2 * i, 3, "%02x", rnd[i]);
    gfx_text(disp, 8, y, line, 1, C_WHITE, C_BLACK), y += 26;
    hw_zeroize(rnd, sizeof(rnd));

    gfx_text(disp, 8, y, "< > pages   OK: new sample", 1, C_GREY, C_BLACK);
    shown_held = 0xFF;
    draw_held();
}

// Derive the test address on first view (PBKDF2 takes a moment on the device).
static const char *derive_test_address(void)
{
    if (test_address[0])
        return test_address;
    uint8_t seed[BIP39_SEED_LEN];
    uint32_t path[BIP32_MAX_DEPTH];
    size_t n;
    bip32_node_t node;
    if (bip39_to_seed(TEST_MNEMONIC, "", seed) == 0 && bip32_parse_path(ETH_PATH, path, BIP32_MAX_DEPTH, &n) == 0 &&
        bip32_derive(seed, sizeof(seed), path, n, &node) == 0)
        eth_address(node.key, test_address);
    else
        snprintf(test_address, sizeof(test_address), "derivation failed");
    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(&node, sizeof(node));
    return test_address;
}

static void draw_address(void)
{
    if (!test_address[0]) {
        gfx_clear(disp, C_BLACK);
        gfx_text_centered(disp, disp->height / 2 - 8, "Deriving...", 1, C_GREY, C_BLACK);
    }
    review_field_t fields[] = {
        {"Address (ETH + Hyperliquid)", derive_test_address(), 1},
        {"Path", ETH_PATH, 0},
        {"Seed", "abandon x11 about", 0},
        {"Public test seed:", "never send funds here", 0},
    };
    review_t r = {"TEST WALLET", C_AMBER, "Receive", fields, 4, "< > pages"};
    review_draw(disp, &r);
}

static void draw_page(void)
{
    if (page == PAGE_STATUS)
        draw_status();
    else if (page == PAGE_ADDRESS)
        draw_address();
    else
        review_draw(disp, page == PAGE_HL_WITHDRAW ? &hl_withdraw : &eth_send);
}

static void flash_result(bool approved)
{
    hw_color_t bg = approved ? C_GREEN : C_RED;
    disp->fill_rect(disp, 0, disp->height / 2 - 40, disp->width, 80, bg);
    gfx_text_centered(disp, disp->height / 2 - 30, approved ? "Approved" : "Rejected", 2, C_BLACK, bg);
    gfx_text_centered(disp, disp->height / 2 + 10, "(demo: nothing signed)", 1, C_BLACK, bg);
    hw_delay_ms(1200);
}

int app_selftest_result(void)
{
    return selftest_rc;
}

void app_init(void)
{
    selftest_rc = wallet_selftest(selftest_msg, sizeof(selftest_msg));
    disp = hw_display();
    page = PAGE_STATUS;
    draw_page();
}

void app_tick(void)
{
    uint8_t pressed = buttons_poll();
    if (pressed & BTN_MASK(BTN_LEFT))
        page = (page + PAGE__COUNT - 1) % PAGE__COUNT;
    else if (pressed & BTN_MASK(BTN_RIGHT))
        page = (page + 1) % PAGE__COUNT;
    else if (page >= PAGE_HL_WITHDRAW && (pressed & (BTN_MASK(BTN_APPROVE) | BTN_MASK(BTN_REJECT))))
        flash_result(pressed & BTN_MASK(BTN_APPROVE));
    else if (!(page == PAGE_STATUS && (pressed & BTN_MASK(BTN_APPROVE))))
        pressed = 0;  // only OK on the status page (new RNG sample) redraws

    if (pressed)
        draw_page();
    else if (page == PAGE_STATUS)
        draw_held();
}
