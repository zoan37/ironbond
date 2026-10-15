// Usage: sim OUT_DIR [W H] [KEYS]
// KEYS is a string of l r x o (left, right, reject, approve); O holds approve
// for 3.5 s (hold-to-confirm). A screenshot
// (PPM) is written before the first key and after each one: OUT_DIR/00.ppm ...
// Time is simulated, so runs are fast and reproducible.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app.h"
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

int main(int argc, char **argv)
{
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
    for (int k = 0; keys[k]; k++) {
        int hold = keys[k] == 'O';
        const char *p = strchr("lrxo", hold ? 'o' : keys[k]);
        if (!p)
            continue;
        sim_buttons = BTN_MASK(p - "lrxo");
        ticks(hold ? 700 : 10);
        sim_buttons = 0;
        ticks(10);
        shot(argv[1], k + 1);
    }
    return 0;
}
