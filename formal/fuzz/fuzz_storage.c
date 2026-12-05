// libFuzzer + ASan/UBSan harness for Ironbond's persistent storage & policy layer:
//   - firmware/hw/flashstore.c (corrupted pages, torn writes, wear compaction, ECC faults, read/write/erase)
//   - firmware/wallet/policy.c (tampered AEAD policy books, legacy v2 migration, passphrase zero-flash)
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hw/flashstore.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "policy.h"
#include "wallet.h"

// 2 banks x 4 KB simulated NOR flash for fast, exhaustive storage fuzzing.
#define FUZZ_BANK_SIZE 4096u
#define FUZZ_PAGE_SIZE 2048u
#define FUZZ_TOTAL_SIZE (2u * FUZZ_BANK_SIZE)

static uint8_t sim_flash[FUZZ_TOTAL_SIZE];
static bool sim_ecc_latched;

static int f_erase(uint32_t offset)
{
    if (offset + FUZZ_PAGE_SIZE > FUZZ_TOTAL_SIZE || (offset % FUZZ_PAGE_SIZE) != 0u)
        return -1;
    memset(sim_flash + offset, 0xFF, FUZZ_PAGE_SIZE);
    return 0;
}

static int f_prog(uint32_t offset, const uint8_t data[16])
{
    if (offset + 16u > FUZZ_TOTAL_SIZE || (offset & 15u) != 0u)
        return -1;
    for (size_t i = 0; i < 16u; i++)
        sim_flash[offset + i] &= data[i];
    return 0;
}

static bool f_take_ecc(void)
{
    bool v = sim_ecc_latched;
    sim_ecc_latched = false;
    return v;
}

// Route hw_storage_* directly into flashstore so policy.c runs against fuzzed flash!
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x5A, len); }
bool hw_rng_is_hardware(void) { return false; }
bool hw_test_seed_allowed(void) { return true; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32]) { memcpy(out, in, 32); return 0; }
bool hw_device_bind_is_hardware(void) { return false; }
int hw_storage_read(const char *name, uint8_t *buf, size_t cap) { return fs_read(name, buf, cap); }
int hw_storage_write(const char *name, const uint8_t *buf, size_t len) { return fs_write(name, buf, len); }
int hw_storage_erase(const char *name) { return fs_erase(name); }

static int inited;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!inited) {
        inited = 1;
        wallet_use_test_seed();
    }
    if (size < 4)
        return 0;

    static const flashstore_dev_t dev = {
        .base = sim_flash,
        .bank_size = FUZZ_BANK_SIZE,
        .page_size = FUZZ_PAGE_SIZE,
        .erase_page = f_erase,
        .program = f_prog,
        .take_ecc_fault = f_take_ecc,
    };

    sim_ecc_latched = (data[0] & 8u) != 0;

    if (data[0] & 1u) {
        // Mode A: seed raw flash banks directly from fuzzer input (corrupt/torn flash + ECC recovery!).
        memset(sim_flash, 0xFF, sizeof(sim_flash));
        size_t copy = size - 1;
        if (copy > sizeof(sim_flash))
            copy = sizeof(sim_flash);
        memcpy(sim_flash, data + 1, copy);
        if (fs_init(&dev) == 0) {
            uint8_t out[256];
            (void)fs_read("seed", out, sizeof(out));
            (void)fs_read("kn73c5da0a", out, sizeof(out));
            (void)fs_write("test", data + 1, copy > 64 ? 64 : copy);
            (void)fs_erase("test");
        }
    } else {
        // Mode B: clean flashstore, inject fuzzed policy blob, exercise policy_apply & policy_record!
        memset(sim_flash, 0xFF, sizeof(sim_flash));
        if (fs_init(&dev) != 0)
            return 0;
        wallet_set_passphrase((data[0] & 2u) ? "hidden" : "");
        policy_clear_ram();

        size_t blen = size - 1;
        if (blen > FS_DATA_MAX)
            blen = FS_DATA_MAX;
        const char *rec = (data[0] & 4u) ? "ag73c5da0a" : "kn73c5da0a";
        (void)fs_write(rec, data + 1, blen);

        intent_t in;
        intent_init(&in, "T", 0, "Send");
        in.has_recipient = true;
        in.has_agent = (data[0] & 4u) != 0;
        for (size_t i = 0; i < 20; i++) {
            in.recipient[i] = data[(i % (size - 1)) + 1];
            in.agent[i] = data[((i + 7) % (size - 1)) + 1];
        }
        const char *why = NULL;
        (void)policy_apply(&in, &why);
        (void)policy_record(&in);
        policy_clear_ram();
        wallet_set_passphrase("");
    }
    return 0;
}
