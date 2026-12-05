// Usage: sim OUT_DIR [W H] [KEYS]
//        sim --serve approve|reject   (needs IRONBOND_SIM_PORT; answers host
//                                      requests with scripted button presses)
// KEYS is a string of l r x o (left, right, reject, approve); O holds approve
// for 3.5 s (hold-to-confirm). If KEYS contains '.', screenshots are taken only
// at each '.' and at the end; otherwise a screenshot
// (PPM) is written before the first key and after each one: OUT_DIR/00.ppm ...
// Time is simulated, so runs are fast and reproducible.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <unistd.h>

#include "app.h"
#include "host.h"
#include "buttons.h"
#include "hw/hw.h"
#include "sim.h"

static uint32_t now_ms;

uint32_t sim_now(void) { return now_ms; }
void sim_sleep(uint32_t ms) { now_ms += ms; }

static void shot(const char *dir, int n)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%02d.ppm", dir, n);
    FILE *f = fopen(path, "wb");
    if (!f) {
        perror(path);
        exit(1);
    }
    fprintf(f, "P6\n%u %u\n255\n", sim_w, sim_h);
    for (size_t i = 0; i < (size_t)sim_w * sim_h; i++) {
        hw_color_t c = sim_fb[i];
        uint8_t rgb[3] = {(c >> 8) & 0xF8, (c >> 3) & 0xFC, (c << 3) & 0xF8};
        fwrite(rgb, 1, 3, f);
    }
    fclose(f);
}

static void ticks(int n)
{
    while (n--) {
        app_tick();
        now_ms += 5;
    }
}

static void hold(button_t b, int n)
{
    sim_buttons = BTN_MASK(b);
    ticks(n);
    sim_buttons = 0;
    ticks(10);
}

// Each pending host request gets a tap on OK (approves a plain request, or moves
// past a warning screen), then, if still pending, a 3.5 s hold for
// hold-to-confirm. With "reject" it taps X instead. Runs until killed.
static int serve(int approve)
{
    hw_init();
    app_init();
    for (;;) {
        ticks(1);
        if (!host_waiting_for_user()) {
            usleep(2000);
            continue;
        }
        ticks(120);  // let the request draw and clear the 500 ms input guard, like a person reading it
        if (!approve) {
            hold(BTN_REJECT, 10);
            continue;
        }
        hold(BTN_APPROVE, 10);       // approves a plain request, or moves past a warning
        if (host_waiting_for_user())
            hold(BTN_APPROVE, 700);  // hold-to-confirm for risky requests
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--serve"))
        return serve(!strcmp(argv[2], "approve"));
    if (argc < 2) {
        fprintf(stderr, "usage: %s OUT_DIR [W H] [KEYS]\n", argv[0]);
        return 2;
    }
    const char *keys = "";
    if (argc >= 4)
        sim_w = atoi(argv[2]), sim_h = atoi(argv[3]);
    if (argc == 3 || argc == 5)
        keys = argv[argc - 1];

    hw_init();
    app_init();
    ticks(10);
    shot(argv[1], 0);
    int marked = strchr(keys, '.') != NULL, shot_n = 1;
    for (int k = 0; keys[k]; k++) {
        if (keys[k] == '.') {
            shot(argv[1], shot_n++);
            continue;
        }
        int hold = keys[k] == 'O';
        const char *p = strchr("lrxo", hold ? 'o' : keys[k]);
        if (!p)
            continue;
        sim_buttons = BTN_MASK(p - "lrxo");
        ticks(hold ? 700 : 10);
        sim_buttons = 0;
        ticks(110);  // >500 ms between scripted presses so review input guard clears naturally
        if (!marked)
            shot(argv[1], k + 1);
    }
    if (marked)
        shot(argv[1], shot_n);
    return 0;
}
