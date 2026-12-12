// TROPIC01 driver against Tropic Square's official TROPIC01 model (ts-tvl),
// through libtropic's POSIX TCP port. Exercises the real libtropic + secure
// session + MAC-and-Destroy PIN scheme, with no hardware:
//   model_server tcp -c firmware/third_party/libtropic/upstream/scripts/tropic01_model/model_cfg.yml
//   build/tests/tropic01_tests [port]
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hw/storage.h"
#include "libtropic_port_posix_tcp.h"
#include "libtropic_trezor_crypto.h"
#include "se_tropic01.h"

static int failures, checks;
#define CHECK(cond, ...)                                \
    do {                                                \
        checks++;                                       \
        if (!(cond)) {                                  \
            failures++;                                 \
            printf("FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        } else {                                        \
            printf("ok    ");                           \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        }                                               \
    } while (0)

// MCU storage (the pinned chip key and AEAD-wrapped SH1 pairing key live here).
static uint8_t pin_store[32];
static int pin_len = -1;
static uint8_t sh1_store[128];
static int sh1_len = -1;
int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (!strcmp(name, "tr01_stpub")) {
        if (pin_len < 0)
            return HW_STORAGE_NOT_FOUND;
        if ((size_t)pin_len > cap)
            return HW_STORAGE_ERROR;
        memcpy(buf, pin_store, (size_t)pin_len);
        return pin_len;
    }
    if (!strcmp(name, "tr01_sh1")) {
        if (sh1_len < 0)
            return HW_STORAGE_NOT_FOUND;
        if ((size_t)sh1_len > cap)
            return HW_STORAGE_ERROR;
        memcpy(buf, sh1_store, (size_t)sh1_len);
        return sh1_len;
    }
    return HW_STORAGE_NOT_FOUND;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    if (!strcmp(name, "tr01_stpub") && len <= sizeof(pin_store)) {
        memcpy(pin_store, buf, len);
        pin_len = (int)len;
        return 0;
    }
    if (!strcmp(name, "tr01_sh1") && len <= sizeof(sh1_store)) {
        memcpy(sh1_store, buf, len);
        sh1_len = (int)len;
        return 0;
    }
    return HW_STORAGE_ERROR;
}
int hw_storage_erase(const char *name)
{
    if (!strcmp(name, "tr01_stpub"))
        pin_len = -1;
    else if (!strcmp(name, "tr01_sh1"))
        sh1_len = -1;
    return 0;
}
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(in[i] ^ 0xA5u);
    return 0;
}
bool hw_device_bind_is_hardware(void) { return false; }

void hw_rng_fill(void *buf, size_t len)
{
    static uint32_t x = 0x2545F491;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13, x ^= x >> 17, x ^= x << 5;
        ((uint8_t *)buf)[i] = (uint8_t)x;
    }
}

static lt_dev_posix_tcp_t dev;
static lt_ctx_trezor_crypto_t crypto;
static lt_handle_t h;

static void reset_handle(void)
{
    memset(&h, 0, sizeof(h));
    h.l2.device = &dev;
    h.l3.crypto_ctx = &crypto;
}

int main(int argc, char **argv)
{
    memset(&dev, 0, sizeof(dev));
    dev.addr = inet_addr("127.0.0.1");
    dev.port = (in_port_t)(argc > 1 ? atoi(argv[1]) : 28992);
    uint8_t pin[32], wrong[32], s1[32], s2[32], left = 0;
    memset(pin, 0x42, 32);
    memset(wrong, 0x43, 32);

    reset_handle();
    CHECK(tr01_provision(&h, pin, 5, s1) == SE_OK, "provision with 5 attempts");
    CHECK(pin_len == 32, "provisioning pinned the chip's identity key (STPUB)");
    pin_store[0] ^= 1;  // as if another chip (or something on the bus) answered
    reset_handle();
    CHECK(tr01_release(&h, pin, s2, &left) == SE_ERROR, "a different chip key: no session, nothing sent");
    pin_store[0] ^= 1;
    reset_handle();
    CHECK(tr01_attempts_left(&h, &left) == SE_OK && left == 5, "5 attempts left (%u)", left);
    reset_handle();
    CHECK(tr01_release(&h, pin, s2, &left) == SE_OK && !memcmp(s1, s2, 32) && left == 5, "right PIN releases the secret");
    reset_handle();
    CHECK(tr01_release(&h, pin, s2, &left) == SE_OK && !memcmp(s1, s2, 32), "right PIN again (every used slot was re-initialized)");
    reset_handle();
    CHECK(tr01_release(&h, wrong, s2, &left) == SE_WRONG_PIN && left == 4, "wrong PIN: refused, 4 left (%u)", left);
    reset_handle();
    CHECK(tr01_release(&h, wrong, s2, &left) == SE_WRONG_PIN && left == 3, "wrong PIN again: 3 left");
    reset_handle();
    CHECK(tr01_release(&h, pin, s2, &left) == SE_OK && !memcmp(s1, s2, 32) && left == 5,
          "right PIN after 2 wrong: secret back, counter refilled");
    for (int i = 4; i >= 1; i--) {
        reset_handle();
        CHECK(tr01_release(&h, wrong, s2, &left) == SE_WRONG_PIN && left == i, "wrong PIN: %d left", i);
    }
    reset_handle();
    CHECK(tr01_release(&h, wrong, s2, &left) == SE_LOCKED && left == 0, "5th wrong PIN: locked");
    reset_handle();
    CHECK(tr01_release(&h, pin, s2, &left) == SE_LOCKED, "locked: even the right PIN gets nothing");
    reset_handle();
    CHECK(tr01_provision(&h, wrong, 5, s2) == SE_OK && memcmp(s1, s2, 32), "re-provision: new PIN, new secret");
    reset_handle();
    CHECK(tr01_release(&h, wrong, s1, &left) == SE_OK && !memcmp(s1, s2, 32), "new PIN works");
    reset_handle();
    CHECK(tr01_wipe(&h) == SE_OK, "wipe");
    reset_handle();
    CHECK(tr01_release(&h, wrong, s1, &left) == SE_ERROR, "after wipe: nothing to release");

    // Corrupt-plus-empty journal recovery (interrupted first setup):
    // release must fail closed, while re-provisioning recovers cleanly.
    reset_handle();
    if (lt_init(&h) == LT_OK) {
        if (lt_session_start(&h, pin_store, TR01_PAIRING_KEY_SLOT_INDEX_0, lt_sh0priv_prod0, lt_sh0pub_prod0) ==
            LT_OK) {
            uint8_t junk[16] = {0xDE, 0xAD, 0xBE, 0xEF};
            (void)lt_r_mem_data_write(&h, TR01_RMEM_SLOT, junk, sizeof(junk));
            lt_session_abort(&h);
        }
        lt_deinit(&h);
    }
    reset_handle();
    CHECK(tr01_release(&h, wrong, s1, &left) == SE_ERROR, "corrupt-plus-empty journal: release fails closed");
    reset_handle();
    CHECK(tr01_provision(&h, pin, 5, s1) == SE_OK, "corrupt-plus-empty journal: provision recovers cleanly");
    reset_handle();
    CHECK(tr01_release(&h, pin, s2, &left) == SE_OK && !memcmp(s1, s2, 32),
          "after corrupt-journal recovery: PIN releases secret");
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
