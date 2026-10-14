#include "app.h"

#include <stdio.h>

#include "buttons.h"
#include "gfx.h"
#include "hw/hw.h"
#include "review.h"
#include "wallet.h"

#define ATECC608_ADDR 0x60

enum { PAGE_STATUS, PAGE_HL_WITHDRAW, PAGE_ETH_SEND, PAGE__COUNT };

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
    "HYPERLIQUID", HW_RGB(80, 230, 200), "Withdraw", hl_fields, sizeof(hl_fields) / sizeof(hl_fields[0]),
};

static const review_field_t eth_fields[] = {
    {"Amount", "0.0500 ETH", 0},
    {"To", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", 1},
    {"Max fee", "0.00042 ETH", 0},
    {"Chain ID", "1", 0},
};
static const review_t eth_send = {
    "ETHEREUM", HW_RGB(140, 150, 255), "Send", eth_fields, sizeof(eth_fields) / sizeof(eth_fields[0]),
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
    snprintf(line, sizeof(line), "Wallet   %s", wallet_status());
    gfx_text(disp, 8, y, line, 1, C_WHITE, C_BLACK), y += 18;

    bool se2 = hw_i2c_probe(HW_I2C_SE2, ATECC608_ADDR);
    gfx_text(disp, 8, y, "SE1      TROPIC01", 1, C_WHITE, C_BLACK);
    gfx_text(disp, 8 + 18 * 8, y, "--", 1, C_GREY, C_BLACK), y += 18;
    gfx_text(disp, 8, y, "SE2      ATECC608", 1, C_WHITE, C_BLACK);
    gfx_text(disp, 8 + 18 * 8, y, se2 ? "found" : "absent", 1, se2 ? C_GREEN : C_GREY, C_BLACK), y += 26;

    hw_rng_fill(rnd, sizeof(rnd));
    gfx_text(disp, 8, y, "TRNG sample", 1, C_GREY, C_BLACK), y += 18;
    for (int i = 0; i < 8; i++)
        snprintf(line + 2 * i, 3, "%02x", rnd[i]);
    gfx_text(disp, 8, y, line, 1, C_WHITE, C_BLACK), y += 26;
    hw_zeroize(rnd, sizeof(rnd));

    gfx_text(disp, 8, y, "< > pages   OK: new sample", 1, C_GREY, C_BLACK);
    shown_held = 0xFF;
    draw_held();
}

static void draw_page(void)
{
    if (page == PAGE_STATUS)
        draw_status();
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

void app_init(void)
{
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
    else if (page != PAGE_STATUS && (pressed & (BTN_MASK(BTN_APPROVE) | BTN_MASK(BTN_REJECT))))
        flash_result(pressed & BTN_MASK(BTN_APPROVE));
    else if (page == PAGE_STATUS && !(pressed & BTN_MASK(BTN_APPROVE)))
        pressed = 0;

    if (pressed)
        draw_page();
    else if (page == PAGE_STATUS)
        draw_held();
}
