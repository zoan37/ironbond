// Fake hardware for the simulator: a framebuffer display, buttons driven by
// the front end, no secure elements, and a pseudo-random "TRNG".
#include <arpa/inet.h>
#include <errno.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "buttons.h"
#include "sha2.h"
#include "hw/hw.h"
#include "sim.h"

uint16_t sim_w = 240, sim_h = 320;
hw_color_t *sim_fb;
uint8_t sim_buttons;
uint32_t sim_rng_state = 0x12345678;

static void fb_fill(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    for (uint16_t j = y; j < y + h && j < d->height; j++)
        for (uint16_t i = x; i < x + w && i < d->width; i++)
            sim_fb[j * d->width + i] = c;
}

static void fb_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *px)
{
    for (uint16_t j = 0; j < h && y + j < d->height; j++)
        for (uint16_t i = 0; i < w && x + i < d->width; i++)
            sim_fb[(y + j) * d->width + x + i] = px[j * w + i];
}

static hw_display_t disp = {.fill_rect = fb_fill, .blit = fb_blit};

hw_display_t *hw_display(void) { return &disp; }
const char *hw_port_name(void) { return "host (sim)"; }
bool hw_test_seed_allowed(void) { return true; }

int hw_init(void)
{
    disp.width = sim_w, disp.height = sim_h;
    sim_fb = calloc((size_t)sim_w * sim_h, sizeof(*sim_fb));
    return sim_fb ? 0 : -1;
}

bool hw_gpio_read(hw_pin_t pin)
{
    if (pin >= HW_PIN_BTN_LEFT && pin <= HW_PIN_BTN_APPROVE)
        return !(sim_buttons & BTN_MASK(pin - HW_PIN_BTN_LEFT));  // active-low
    return true;
}

void hw_gpio_write(hw_pin_t pin, bool level) {}
int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len) { return -1; }
int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len) { return -1; }
int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len) { return -1; }
bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr) { return false; }

// NOT random. Simulator only; it must never generate a seed anyone uses.
void hw_rng_fill(void *buf, size_t len)
{
    if (getenv("IRONBOND_SIM_RNG_ZERO")) {  // scripted UI tests: wheels start at a known digit
        memset(buf, 0, len);
        return;
    }
    uint32_t x = sim_rng_state;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13, x ^= x >> 17, x ^= x << 5;
        ((uint8_t *)buf)[i] = x;
    }
    sim_rng_state = x;
}

bool hw_rng_is_hardware(void) { return false; }

void hw_delay_ms(uint32_t ms) { sim_sleep(ms); }
uint32_t hw_millis(void) { return sim_now(); }
#ifndef SIM_FUZZ  // the fuzz harness (firmware/fuzz) supplies its own transport
// Host transport: a local TCP port (IRONBOND_SIM_PORT, default off) standing in
// for USB, so tools/ironbond.py and the extension can talk to the simulator.
static int listen_fd = -1, client_fd = -1;
static bool transport_tried;

static void transport_setup(void)
{
    transport_tried = true;
    const char *port = getenv("IRONBOND_SIM_PORT");
    if (!port)
        return;
    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(port)),
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(listen_fd, (struct sockaddr *)&a, sizeof(a)) || listen(listen_fd, 1)) {
        perror("sim transport");
        close(listen_fd);
        listen_fd = -1;
        return;
    }
    fcntl(listen_fd, F_SETFL, O_NONBLOCK);
    fprintf(stderr, "sim: listening on 127.0.0.1:%s\n", port);
}

int hw_transport_write(const uint8_t *buf, size_t len)
{
    if (client_fd < 0)
        return (int)len;
    return (int)send(client_fd, buf, len, MSG_NOSIGNAL);
}

int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms)
{
    if (!transport_tried)
        transport_setup();
    if (listen_fd < 0)
        return 0;
    if (client_fd < 0) {
        client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0)
            return 0;
        fcntl(client_fd, F_SETFL, O_NONBLOCK);
    }
    ssize_t n = recv(client_fd, buf, max, 0);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
        close(client_fd);  // host went away; wait for the next one
        client_fd = -1;
        return 0;
    }
    return n < 0 ? 0 : (int)n;
}
#endif

// Persistent storage: one file per record in $IRONBOND_SIM_STATE. Unset means
// RAM only (tests stay isolated; nothing survives a restart).
#define SIM_RECORDS 16
static struct {
    char name[16];
    uint8_t data[2048];
    int len;
} ram[SIM_RECORDS];

static int path_for(const char *name, char *out, size_t cap)
{
    const char *dir = getenv("IRONBOND_SIM_STATE");
    if (!dir)
        return -1;
    snprintf(out, cap, "%s/%s.bin", dir, name);
    return 0;
}

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    char path[512];
    if (path_for(name, path, sizeof(path)) == 0) {
        FILE *f = fopen(path, "rb");
        if (!f)
            return errno == ENOENT ? HW_STORAGE_NOT_FOUND : HW_STORAGE_ERROR;
        int n = (int)fread(buf, 1, cap, f);
        int extra = fgetc(f);
        int err = ferror(f);
        fclose(f);
        if (err || extra != EOF) {
            memset(buf, 0, cap);
            return HW_STORAGE_ERROR;
        }
        return n;
    }
    for (int i = 0; i < SIM_RECORDS; i++)
        if (ram[i].len > 0 && !strcmp(ram[i].name, name)) {
            if ((size_t)ram[i].len > cap)
                return HW_STORAGE_ERROR;
            memcpy(buf, ram[i].data, ram[i].len);
            return ram[i].len;
        }
    return HW_STORAGE_NOT_FOUND;
}

int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    char path[512], tmp[520];
    if (path_for(name, path, sizeof(path)) == 0) {
        snprintf(tmp, sizeof(tmp), "%s.tmp", path);  // write-then-rename: never half a record
        FILE *f = fopen(tmp, "wb");
        if (!f || fwrite(buf, 1, len, f) != len) {
            if (f)
                fclose(f);
            return -1;
        }
        fclose(f);
        return rename(tmp, path);
    }
    if (len > sizeof(ram[0].data))
        return -1;
    int slot = -1;
    for (int i = 0; i < SIM_RECORDS && slot < 0; i++)  // existing record first...
        if (ram[i].len > 0 && !strcmp(ram[i].name, name))
            slot = i;
    for (int i = 0; i < SIM_RECORDS && slot < 0; i++)  // ...else the first free one
        if (ram[i].len <= 0)
            slot = i;
    if (slot < 0)
        return -1;
    snprintf(ram[slot].name, sizeof(ram[slot].name), "%s", name);
    memcpy(ram[slot].data, buf, len);
    ram[slot].len = (int)len;
    return 0;
}

#ifdef SIM_FUZZ
void sim_storage_reset(void)
{
    memset(ram, 0, sizeof(ram));
}
#endif

int hw_storage_erase(const char *name)
{
    char path[512];
    if (path_for(name, path, sizeof(path)) == 0) {
        remove(path);
        return 0;
    }
    for (int i = 0; i < SIM_RECORDS; i++)
        if (ram[i].len > 0 && !strcmp(ram[i].name, name))
            ram[i].len = 0;
    return 0;
}

int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    // Simulated: a public constant, so nothing is actually bound to this machine.
    uint8_t buf[48] = "ironbond-sim-device-bind-v1.....";
    memcpy(buf + 16, in, 32);
    sha256_Raw(buf, sizeof(buf), out);
    return 0;
}

bool hw_device_bind_is_hardware(void) { return false; }
