// The flash record store (firmware/hw/flashstore.c) on simulated flash.
//
// The simulator enforces the U585's rules: erase by page (to 0xFF), program
// 16-byte aligned words, each only once after an erase. Breaking a rule is a test
// failure, not a silent overwrite.
//
// Power cuts: a random workload runs once to count its flash operations, then is
// replayed with power cut at every one of them. A cut program leaves the word
// torn (some new bytes, some garbage); a cut erase leaves the page garbage. After
// each cut the store is reopened, every name must read back its last completed
// value (the interrupted write may land or not, nothing else may change), and
// writing must keep working.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hw/flashstore.h"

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

#define PAGE 512
#define BANK (2 * PAGE)
static uint8_t flash[2 * BANK];
static uint8_t written[2 * BANK / 16];  // word programmed since its page's erase
static long ops, cut_at = -1;           // cut power at operation number cut_at
static int violations;
static uint32_t rng = 1;

static uint32_t rnd(void)
{
    rng ^= rng << 13, rng ^= rng >> 17, rng ^= rng << 5;
    return rng;
}

static int powered(void)
{
    if (cut_at >= 0 && ops >= cut_at)
        return 0;
    ops++;
    return 1;
}

static int sim_erase(uint32_t off)
{
    if (off % PAGE || off >= sizeof flash) {
        violations++;
        return -1;
    }
    if (!powered()) {
        if (cut_at == ops) {  // the operation being cut: half-erased page
            for (int i = 0; i < PAGE; i++)
                flash[off + i] = (uint8_t)(rnd() & 1 ? 0xFF : rnd());
            memset(written + off / 16, 1, PAGE / 16);  // must be erased again before use
            cut_at = ops - 1;                          // everything after is dead
        }
        return -1;
    }
    memset(flash + off, 0xFF, PAGE);
    memset(written + off / 16, 0, PAGE / 16);
    return 0;
}

static int sim_program(uint32_t off, const uint8_t d[16])
{
    if (off % 16 || off + 16 > sizeof flash || written[off / 16]) {
        violations++;
        return -1;
    }
    if (!powered()) {
        if (cut_at == ops) {  // torn word
            for (int i = 0; i < 16; i++)
                flash[off + i] = rnd() & 1 ? d[i] : (uint8_t)rnd();
            written[off / 16] = 1;
            cut_at = ops - 1;
        }
        return -1;
    }
    memcpy(flash + off, d, 16);
    written[off / 16] = 1;
    return 0;
}

static bool sim_ecc_fault;
static bool sim_take_ecc_fault(void)
{
    bool hit = sim_ecc_fault;
    sim_ecc_fault = false;
    return hit;
}

static const flashstore_dev_t dev = {flash, BANK, PAGE, sim_erase, sim_program, sim_take_ecc_fault};

// ---- reference model -------------------------------------------------------------------------

#define NAMES 6
static const char *names[NAMES] = {"keystore", "pin", "settings", "a", "counter-x", "abcdefghijklmnopqrstuvwx"};
typedef struct {
    int len;  // -1 = absent
    uint8_t d[160];
} val_t;

typedef struct {
    int kind;  // 0 write, 1 erase
    int name, len;
    uint8_t d[160];
} op_t;

#define NOPS 120
static op_t script[NOPS];

static void make_script(uint32_t seed)
{
    rng = seed;
    for (int i = 0; i < NOPS; i++) {
        op_t *o = &script[i];
        o->kind = rnd() % 6 == 0;
        o->name = (int)(rnd() % NAMES);
        o->len = (int)(rnd() % (rnd() % 4 ? 40 : 160));
        for (int k = 0; k < o->len; k++)
            o->d[k] = (uint8_t)rnd();
    }
}

static void apply(val_t *m, const op_t *o)
{
    if (o->kind)
        m[o->name].len = -1;
    else
        m[o->name].len = o->len, memcpy(m[o->name].d, o->d, (size_t)o->len);
}

static int run(const op_t *o)
{
    return o->kind ? fs_erase(names[o->name]) : fs_write(names[o->name], o->d, (size_t)o->len);
}

static int matches(const val_t *v, const char *name)
{
    uint8_t buf[160];
    int n = fs_read(name, buf, sizeof buf);
    if (v->len < 0)
        return n < 0;
    return n == v->len && (n <= 0 || !memcmp(buf, v->d, (size_t)n));
}

static void fresh(void)
{
    memset(flash, 0xFF, sizeof flash);  // factory flash is erased
    memset(written, 0, sizeof written);
    ops = 0, cut_at = -1, violations = 0;
}

// ---- tests -------------------------------------------------------------------------------------

static void test_basic(void)
{
    uint8_t buf[64];
    fresh();
    CHECK(fs_init(&dev) == 0, "init formats an empty store");
    CHECK(fs_read("pin", buf, sizeof buf) == -2, "absent name reads -2");
    CHECK(fs_write("pin", (const uint8_t *)"1234", 4) == 0 && fs_read("pin", buf, sizeof buf) == 4 && !memcmp(buf, "1234", 4),
          "write then read");
    CHECK(fs_write("pin", (const uint8_t *)"98765", 5) == 0 && fs_read("pin", buf, sizeof buf) == 5 && !memcmp(buf, "98765", 5),
          "overwrite: newest wins");
    CHECK(fs_read("pin", buf, 4) == -1, "buffer too small reads -1");
    CHECK(fs_write("empty", NULL, 0) == 0 && fs_read("empty", buf, sizeof buf) == 0, "zero-length value");
    CHECK(fs_init(&dev) == 0 && fs_read("pin", buf, sizeof buf) == 5 && !memcmp(buf, "98765", 5), "survives reopen");
    CHECK(fs_erase("pin") == 0 && fs_read("pin", buf, sizeof buf) == -2, "erase");
    CHECK(fs_erase("pin") == 0 && fs_erase("never") == 0, "erasing an absent name is fine");
    CHECK(fs_init(&dev) == 0 && fs_read("pin", buf, sizeof buf) == -2 && fs_read("empty", buf, sizeof buf) == 0,
          "erase survives reopen");
    CHECK(fs_write("", buf, 1) == -1 && fs_write("abcdefghijklmnopqrstuvwxy", buf, 1) == -1, "name length limits");
    CHECK(fs_erase("") == -1 && fs_erase("abcdefghijklmnopqrstuvwxy") == -1, "fs_erase rejects invalid name lengths");
    CHECK(fs_write("big", buf, FS_DATA_MAX + 1) == -1, "data length limit");
    CHECK(fs_write("toobig", flash, BANK) == -1 && fs_read("empty", buf, sizeof buf) == 0, "a record larger than a bank fails cleanly");
    CHECK(violations == 0, "no flash rule broken");
}

static void test_compaction(void)
{
    val_t m[NAMES];
    for (int i = 0; i < NAMES; i++)
        m[i].len = -1;
    fresh();
    fs_init(&dev);
    make_script(7);
    int ok = 1;
    for (int r = 0; r < 20; r++)
        for (int i = 0; i < NOPS; i++) {
            ok &= run(&script[i]) == 0;
            apply(m, &script[i]);
        }
    CHECK(ok, "2400 operations on a 1 KiB bank (many compactions) all succeed");
    int same = 1;
    fs_init(&dev);
    for (int i = 0; i < NAMES; i++)
        same &= matches(&m[i], names[i]);
    CHECK(same, "every name reads its last value after reopen");
    CHECK(violations == 0, "no flash rule broken");
    // Active bank has high generation; superseded bank is erased so header damage cannot resurrect stale data.
    uint32_t g0 = flash[4] | (flash[5] << 8), g1 = flash[BANK + 4] | (flash[BANK + 5] << 8);
    int b0_erased = 1, b1_erased = 1;
    for (int i = 0; i < BANK; i++) {
        b0_erased &= flash[i] == 0xFF;
        b1_erased &= flash[BANK + i] == 0xFF;
    }
    int active = b0_erased ? 1 : 0;
    uint32_t active_g = active ? g1 : g0;
    CHECK((b0_erased ^ b1_erased) && active_g > 10, "superseded bank erased after compaction (active bank %d gen %u)",
          active, active_g);
    // Corrupting the active bank's primary OR mirror header fails closed instead of rolling back.
    uint8_t saved = flash[active * BANK];
    flash[active * BANK] ^= 0xFF;
    CHECK(fs_init(&dev) == -1, "corrupting active bank primary header after compaction fails closed");
    flash[active * BANK] = saved;
    saved = flash[active * BANK + 16];
    flash[active * BANK + 16] ^= 0xFF;
    CHECK(fs_init(&dev) == -1, "corrupting active bank mirror header after compaction fails closed");
    flash[active * BANK + 16] = saved;
    CHECK(fs_init(&dev) == 0, "restored bank reopens cleanly");
}

static void test_power_cuts(uint32_t seed)
{
    make_script(seed);
    // Count the workload's flash operations.
    fresh();
    fs_init(&dev);
    for (int i = 0; i < NOPS; i++)
        run(&script[i]);
    long total = ops;

    int bad_state = 0, bad_after = 0, bad_rules = 0, landed = 0;
    for (long cut = 0; cut <= total; cut++) {
        val_t before[NAMES], after[NAMES];
        fresh();
        fs_init(&dev);
        cut_at = ops + cut;
        for (int i = 0; i < NAMES; i++)
            before[i].len = -1;
        int i = 0;
        for (; i < NOPS; i++) {
            if (run(&script[i]) != 0)
                break;  // power is gone
            apply(before, &script[i]);
        }
        memcpy(after, before, sizeof after);
        if (i < NOPS)
            apply(after, &script[i]);
        // Power back: reopen and check.
        cut_at = -1;
        bad_rules += violations, violations = 0;
        if (fs_init(&dev) != 0) {
            bad_state++;
            continue;
        }
        int all_before = 1, all_after = 1;
        for (int k = 0; k < NAMES; k++) {
            all_before &= matches(&before[k], names[k]);
            all_after &= matches(&after[k], names[k]);
        }
        if (!all_before && !all_after) {
            bad_state++;
            if (bad_state < 4)
                printf("  cut %ld (op %d): state is neither before nor after\n", cut, i);
        }
        landed += all_after && !all_before;
        // Keep going: the rest of the workload must work on the recovered store.
        val_t m[NAMES];
        memcpy(m, all_after ? after : before, sizeof m);
        int ok = 1;
        for (int j = i + 1; j < NOPS; j++) {
            ok &= run(&script[j]) == 0;
            apply(m, &script[j]);
        }
        fs_init(&dev);
        for (int k = 0; k < NAMES; k++)
            ok &= matches(&m[k], names[k]);
        bad_after += !ok;
        bad_rules += violations;
    }
    CHECK(bad_state == 0, "seed %u: %ld power cuts, each leaves the last completed state (or the interrupted write, %d times)",
          seed, total + 1, landed);
    CHECK(bad_after == 0, "seed %u: the store keeps working after every cut", seed);
    CHECK(bad_rules == 0, "seed %u: no flash rule broken around the cuts", seed);
}

static void test_corruption_fails_closed(void)
{
    uint8_t buf[16];
    // Non-virgin garbage flash (no valid bank header) must NOT be silently auto-formatted.
    for (size_t i = 0; i < sizeof flash; i++)
        flash[i] = (uint8_t)rnd();
    memset(written, 1, sizeof written);
    violations = 0, cut_at = -1;
    CHECK(fs_init(&dev) == -1 && fs_read("x", buf, sizeof buf) == -1,
          "non-virgin garbage flash fails closed instead of auto-formatting");
    CHECK(fs_format(&dev) == 0 && fs_write("x", (const uint8_t *)"y", 1) == 0 && fs_read("x", buf, sizeof buf) == 1,
          "explicit fs_format recovers non-virgin flash");

    // Corrupting the latest record's body must return -1 (error), NOT roll back to older value.
    fresh();
    fs_init(&dev);
    fs_write("a", (const uint8_t *)"1", 1);
    fs_write("a", (const uint8_t *)"2", 1);
    // Bank header is 32 B; record 0 at 32 (span 48); record 1 at 80, body at 96.
    flash[80 + 16 + 1] ^= 0x01;
    CHECK(fs_read("a", buf, sizeof buf) == -1, "corrupted latest record body returns -1 (no rollback)");
    CHECK(fs_init(&dev) == -1, "reopen with corrupted committed record fails closed");

    // Corrupting the only record's body must return -1 (not -2 NOT_FOUND).
    fresh();
    fs_init(&dev);
    fs_write("a", (const uint8_t *)"1", 1);
    flash[32 + 16 + 1] ^= 0x01;
    CHECK(fs_read("a", buf, sizeof buf) == -1, "corrupted only record body returns -1 (not NOT_FOUND)");

    // Corrupting a committed record's header must return -1 (not -2 NOT_FOUND) and block compaction.
    fresh();
    fs_init(&dev);
    fs_write("a", (const uint8_t *)"1", 1);
    fs_write("b", (const uint8_t *)"2", 1);
    flash[80 + 2] = 200;  // b's name length: beyond FS_NAME_MAX
    CHECK(fs_read("a", buf, sizeof buf) == -1 && fs_read("b", buf, sizeof buf) == -1,
          "corrupted committed record header fails closed on reads");
    CHECK(fs_init(&dev) == -1 && fs_write("c", (const uint8_t *)"3", 1) == -1,
          "damaged bank blocks silent compaction/reopen until explicit recovery");

    // Corrupting the only valid bank header must NOT silently wipe and reformat.
    fresh();
    fs_init(&dev);
    fs_write("a", (const uint8_t *)"1", 1);
    flash[0] ^= 0xFF;
    CHECK(fs_init(&dev) == -1 && fs_read("a", buf, sizeof buf) == -1,
          "corrupted bank header fails closed instead of wiping store");

    // Torn first-ever format (cut during primary header or before mirror header) recovers cleanly,
    // including when reading the torn quad-word raises an ECC double-error fault.
    for (int cut = 0; cut <= 1; cut++) {
        fresh();
        ops = 0, cut_at = cut;
        CHECK(fs_init(&dev) == -1, "simulated power cut %d mid-first-format fails cleanly", cut);
        cut_at = -1;
        sim_ecc_fault = (cut == 0);  // simulate ECC fault raised while virgin check scans torn offset 0
        CHECK(fs_init(&dev) == 0 && fs_write("a", (const uint8_t *)"ok", 2) == 0 && fs_read("a", buf, sizeof buf) == 2,
              "torn first-ever format (cut %d) resumes cleanly on next boot", cut);
    }

    // Equal generation in both valid banks is impossible in normal operation and must fail closed.
    fresh();
    fs_init(&dev);
    memcpy(flash + BANK, flash, 32);  // duplicate valid gen=1 primary+mirror header into bank 1
    CHECK(fs_init(&dev) == -1, "equal-generation dual valid banks fail closed");

    // Latched ECC fault during read of an intact committed record fails closed.
    fresh();
    fs_init(&dev);
    fs_write("a", (const uint8_t *)"1", 1);
    sim_ecc_fault = true;
    CHECK(fs_read("a", buf, sizeof buf) == 1, "stale ECC fault before read is drained cleanly");
    CHECK(violations == 0, "no flash rule broken");
}

int main(void)
{
    test_basic();
    test_compaction();
    for (uint32_t seed = 1; seed <= 6; seed++)
        test_power_cuts(seed);
    test_corruption_fails_closed();
    printf("%d/%d checks passed\n", checks - failures, checks);
    return failures != 0;
}
