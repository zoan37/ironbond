// ATECC608 driver, without the chip:
//  1. the host-side MAC/digest arithmetic, byte-for-byte against Microchip's
//     cryptoauthlib (vectors from tools/gen_atecc_vectors.c);
//  2. the whole PIN scheme (se_atecc.c) against a fake ATECC608 on the I2C bus.
//
// The fake speaks the real wire protocol (wake, CRC-16 packets, NACK while busy)
// and enforces the access rules se_atecc.h assumes:
//   - slots 1 and 3 never readable; slot 4 readable only encrypted (GenDig with
//     slot 1) after a successful CheckMac on slot 3; slot 6 readable in clear;
//   - writes (GenDig with the WriteKey slot, then MAC): slot 4 with slot 1 (the
//     pairing key); slots 3, 5 and 6 with slot 5 (the reset key, the bootstrap key
//     on a fresh chip);
//   - slot 3 (LimitedUse) refuses once counter 0 >= the match value in slot 6;
//   - sleep clears TempKey and authorization; CheckMac never advances the counter.
// Those rules are this test's model of the datasheet, not the datasheet: they are
// the list to confirm on a spare chip (docs/secure-elements.md).
#include <stdio.h>
#include <string.h>

#include "atecc.h"
#include "atecc_vectors.h"
#include "se_atecc.h"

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

// ---- hw_ stubs -----------------------------------------------------------------------------

static uint32_t now_ms;
uint32_t hw_millis(void) { return now_ms; }
void hw_delay_ms(uint32_t ms) { now_ms += ms; }

static uint64_t rng = 0x123456789abcdefULL;
void hw_rng_fill(void *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        rng ^= rng << 13, rng ^= rng >> 7, rng ^= rng << 17;
        ((uint8_t *)buf)[i] = (uint8_t)(rng >> 24);
    }
}

static uint8_t pair_key[32];
static uint8_t pair_rec[128];
static int pair_rec_len = -1;
bool hw_device_bind_is_hardware(void) { return false; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(in[i] ^ 0x5A);
    return 0;
}
int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (strcmp(name, "atecc_pair") != 0 || pair_rec_len < 0 || (size_t)pair_rec_len > cap)
        return -1;
    memcpy(buf, pair_rec, (size_t)pair_rec_len);
    return pair_rec_len;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    if (strcmp(name, "atecc_pair") != 0 || len > sizeof(pair_rec))
        return -1;
    memcpy(pair_rec, buf, len);
    pair_rec_len = (int)len;
    return 0;
}
int hw_storage_erase(const char *name)
{
    if (strcmp(name, "atecc_pair") == 0)
        pair_rec_len = -1;
    return 0;
}

// ---- the fake ATECC608 ----------------------------------------------------------------------

static struct {
    bool awake;
    uint8_t sn[9], slot[16][32];
    uint32_t counter;
    uint8_t tk[32];
    bool tk_valid;
    int tk_gendig;  // slot GenDig'd into TempKey, or -1
    bool auth3;     // CheckMac on slot 3 succeeded since wake
    uint8_t out[40], out_len, out_pos;
    int busy;          // NACK this many reads (command executing)
    int cut_after;     // power cut after this many commands (-1: never)
    bool force_status_zero;  // glitch: reply 1-byte status 0x00 even to data commands
    int commands, checkmacs;
    uint8_t bus[1 << 16];  // every byte on the wire, both directions
    size_t bus_len;
} chip;

static uint32_t match_of(void)
{
    const uint8_t *m = chip.slot[ATC_SLOT_MATCH];
    return (uint32_t)m[0] | (uint32_t)m[1] << 8 | (uint32_t)m[2] << 16 | (uint32_t)m[3] << 24;
}

static void log_bus(const uint8_t *p, size_t n)
{
    if (chip.bus_len + n <= sizeof(chip.bus)) {
        memcpy(chip.bus + chip.bus_len, p, n);
        chip.bus_len += n;
    }
}

static void respond(const uint8_t *data, uint8_t n)
{
    chip.out[0] = (uint8_t)(n + 3);
    memcpy(chip.out + 1, data, n);
    uint16_t c = atecc_crc(chip.out, n + 1u);
    chip.out[n + 1] = (uint8_t)c, chip.out[n + 2] = (uint8_t)(c >> 8);
    chip.out_len = (uint8_t)(n + 3), chip.out_pos = 0, chip.busy = 2;
}

static void status(uint8_t s) { respond(&s, 1); }

static void execute(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *d, uint8_t dn)
{
    if (chip.force_status_zero)
        return status(0x00);
    uint8_t r[32];
    bool tk_ok = chip.tk_valid;
    chip.tk_valid = op == ATECC_OP_GENDIG && tk_ok;  // most commands consume TempKey
    if (op != ATECC_OP_GENDIG && op != ATECC_OP_READ && op != ATECC_OP_WRITE)
        chip.tk_gendig = -1;
    switch (op) {
    case ATECC_OP_READ: {
        int slot = (p2 >> 3) & 0xF;
        if (p1 == (ATECC_ZONE_CONFIG | ATECC_ZONE_32) && p2 == 0) {
            memset(r, 0, 32);
            memcpy(r, chip.sn, 4);
            memcpy(r + 8, chip.sn + 4, 5);
            return respond(r, 32);
        }
        if (p1 == (ATECC_ZONE_CONFIG | ATECC_ZONE_32) && p2 == (2u << 3) && chip.sn[0]) {
            memset(r, 0, 32);  // LockValue = 0x00, LockConfig = 0x00 (locked chip)
            return respond(r, 32);
        }
        if (p1 != (ATECC_ZONE_DATA | ATECC_ZONE_32))
            return status(0x0F);
        if (slot == ATC_SLOT_MATCH)
            return respond(chip.slot[slot], 32);
        if (slot == ATC_SLOT_SECRET && tk_ok && chip.tk_gendig == ATC_SLOT_READ && chip.auth3) {
            for (int i = 0; i < 32; i++)
                r[i] = chip.slot[slot][i] ^ chip.tk[i];
            return respond(r, 32);
        }
        return status(0x0F);
    }
    case ATECC_OP_COUNTER:
        if (p1 == 1) {
            if (chip.counter >= match_of())
                return status(0x0F);  // real ATECC608B: Counter 0 refuses to increment past CountMatch
            chip.counter++;
        }
        for (int i = 0; i < 4; i++)
            r[i] = (uint8_t)(chip.counter >> (8 * i));
        return respond(r, 4);
    case ATECC_OP_RANDOM:
        if (p1 != 0 || p2 != 0 || dn != 0)
            return status(0x0F);  // Microchip datasheet §5.1.5: Random takes 0 data bytes (Count=7)
        hw_rng_fill(r, 32);
        return respond(r, 32);
    case ATECC_OP_NONCE:
        if (p1 != 0 || dn != 20)
            return status(0x0F);
        hw_rng_fill(r, 32);
        atecc_calc_nonce(r, d, chip.tk);
        chip.tk_valid = true;
        return respond(r, 32);
    case ATECC_OP_GENDIG:
        if (!tk_ok || p1 != ATECC_ZONE_DATA || p2 > 15 ||
            (p2 == ATC_SLOT_PROOF && chip.counter >= match_of()) ||
            (p2 == ATC_SLOT_READ && !chip.auth3))
            return chip.tk_valid = false, status(0x0F);
        atecc_calc_gendig(chip.slot[p2], p2, chip.sn, chip.tk);
        chip.tk_gendig = p2;
        return status(0x00);
    case ATECC_OP_CHECKMAC: {
        chip.checkmacs++;
        if (!tk_ok || p1 != 0x01 || p2 != ATC_SLOT_PROOF || dn != 77 || chip.counter >= match_of())
            return status(0x0F);
        chip.counter++;  // real ATECC608B: LimitedUse slot auto-increments Counter 0 on every CheckMac
        atecc_calc_checkmac(chip.slot[p2], chip.tk, d + 64, chip.sn, r);
        chip.auth3 = memcmp(r, d + 32, 32) == 0;
        return status(chip.auth3 ? 0x00 : 0x01);
    }
    case ATECC_OP_WRITE: {
        int slot = (p2 >> 3) & 0xF;
        int key = slot == ATC_SLOT_SECRET ? ATC_SLOT_PAIR : ATC_SLOT_RESET;
        bool allowed = slot == ATC_SLOT_PAIR || slot == ATC_SLOT_READ || slot == ATC_SLOT_SECRET ||
                       slot == ATC_SLOT_PROOF || slot == ATC_SLOT_RESET || slot == ATC_SLOT_MATCH;
        if (!allowed || !tk_ok || chip.tk_gendig != key || p1 != (ATECC_ZONE_DATA | ATECC_ZONE_32) || dn != 64)
            return status(0x0F);
        uint8_t plain[32], enc[32], mac[32];
        for (int i = 0; i < 32; i++)
            plain[i] = d[i] ^ chip.tk[i];
        atecc_calc_write(chip.tk, p1, p2, chip.sn, plain, enc, mac);
        if (memcmp(mac, d + 32, 32))
            return status(0x0F);
        memcpy(chip.slot[slot], plain, 32);
        return status(0x00);
    }
    default:
        return status(0x0F);
    }
}

int hw_i2c_write(int bus, uint8_t addr, const uint8_t *buf, size_t len)
{
    (void)bus;
    log_bus(buf, len);
    if (addr == 0x00) {  // wake pulse
        chip.awake = true;
        chip.auth3 = chip.tk_valid = false;
        chip.tk_gendig = -1;
        static const uint8_t woke[1] = {0x11};
        respond(woke, 1);
        chip.busy = 0;
        return -1;  // not acknowledged
    }
    if (addr != ATECC_ADDR || !chip.awake || len < 1)
        return -1;
    if (buf[0] == 0x01) {  // sleep
        chip.awake = chip.auth3 = chip.tk_valid = false;
        return 0;
    }
    if (buf[0] != 0x03 || len < 8 || buf[1] != len - 1 || atecc_crc(buf + 1, len - 3) != (buf[len - 2] | buf[len - 1] << 8))
        return status(0xFF), 0;
    if (chip.cut_after >= 0 && chip.commands >= chip.cut_after) {  // power cut: the command never runs
        chip.awake = chip.auth3 = chip.tk_valid = false;
        return -1;
    }
    chip.commands++;
    execute(buf[2], buf[3], (uint16_t)(buf[4] | buf[5] << 8), buf + 6, (uint8_t)(len - 8));
    return 0;
}

int hw_i2c_read(int bus, uint8_t addr, uint8_t *buf, size_t len)
{
    (void)bus;
    if (addr != ATECC_ADDR || !chip.awake || chip.out_pos >= chip.out_len)
        return -1;
    if (chip.busy) {
        chip.busy--;
        return -1;
    }
    if (len > (size_t)(chip.out_len - chip.out_pos))
        return -1;
    memcpy(buf, chip.out + chip.out_pos, len);
    log_bus(buf, len);
    chip.out_pos = (uint8_t)(chip.out_pos + len);
    return 0;
}

// A freshly locked chip, as the bring-up tool would leave it.
static void fresh_chip(void)
{
    memset(&chip, 0, sizeof(chip));
    chip.cut_after = -1;
    chip.tk_gendig = -1;
    const uint8_t sn[9] = {0x01, 0x23, 0xAB, 0xCD, 0x10, 0x20, 0x30, 0x40, 0xEE};
    memcpy(chip.sn, sn, 9);
    hw_rng_fill(pair_key, 32);
    atc_store_pair(pair_key);
    memcpy(chip.slot[ATC_SLOT_PAIR], pair_key, 32);
    atc_read_key(pair_key, chip.slot[ATC_SLOT_READ]);
    atc_bootstrap_key(pair_key, chip.slot[ATC_SLOT_RESET]);
    atecc_calc_match(32, chip.slot[ATC_SLOT_MATCH]);
    chip.slot[ATC_SLOT_MATCH][8] = 10;
    chip.counter = 22;  // 10 tries for the bring-up zero proof
}

static bool contains(const uint8_t *hay, size_t n, const uint8_t *needle, size_t k)
{
    for (size_t i = 0; i + k <= n; i++)
        if (!memcmp(hay + i, needle, k))
            return true;
    return false;
}

int main(void)
{
    // ---- 1. arithmetic vs cryptoauthlib --------------------------------------------------
    static const uint8_t wake[2] = {0x04, 0x11};
    CHECK(atecc_crc(wake, 2) == 0x4333, "CRC-16 of the wake response is 0x4333 (datasheet: 04 11 33 43)");
    for (size_t i = 0; i < sizeof(atecc_vecs) / sizeof(atecc_vecs[0]); i++) {
        const atecc_vec_t *v = &atecc_vecs[i];
        uint8_t tk[32], resp[32], enc[32], mac[32];
        atecc_calc_nonce(v->rand_out, v->num_in, tk);
        CHECK(!memcmp(tk, v->tk_nonce, 32), "vector %zu: Nonce TempKey", i);
        atecc_calc_checkmac(v->key, tk, v->other, v->sn, resp);
        CHECK(!memcmp(resp, v->checkmac, 32), "vector %zu: CheckMac response", i);
        atecc_calc_gendig(v->key, v->slot, v->sn, tk);
        CHECK(!memcmp(tk, v->tk_gendig, 32), "vector %zu: GenDig TempKey (slot %u)", i, v->slot);
        atecc_calc_write(tk, 0x82, atecc_slot_addr(v->slot, 0), v->sn, v->data, enc, mac);
        CHECK(!memcmp(enc, v->enc, 32) && !memcmp(mac, v->mac, 32), "vector %zu: encrypted Write data + MAC", i);
    }
    for (size_t i = 0; i < sizeof(match_vecs) / sizeof(match_vecs[0]); i++) {
        uint8_t e[8];
        CHECK(atecc_calc_match(match_vecs[i].limit, e) && !memcmp(e, match_vecs[i].enc, 8), "counter-match encoding %u",
              match_vecs[i].limit);
    }
    uint8_t e[8];
    CHECK(!atecc_calc_match(33, e) && !atecc_calc_match(2097152, e), "counter-match rejects unaligned / too large");

    // ---- 2. the PIN scheme against the fake chip -------------------------------------------
    uint8_t A[32], B[32], W[32], R[32], R2[32], s1[32], s2[32], s[32], left = 0;
    memset(A, 0xA1, 32), memset(B, 0xB2, 32), memset(W, 0x77, 32), memset(R, 0x5E, 32), memset(R2, 0x6F, 32);

    fresh_chip();
    memset(chip.slot[ATC_SLOT_RESET], 0, 32);  // a public bootstrap value would leak the first reset key
    CHECK(atc_provision(A, 10, R, s1) == SE_BOUND, "a chip whose slot 5 is zeros is refused, not set up");
    fresh_chip();
    CHECK(pair_rec_len == 4 + 1 + 12 + 32 + 16 && memcmp(pair_rec, "IBSE", 4) == 0 &&
              !contains(pair_rec, (size_t)pair_rec_len, pair_key, 32),
          "ATECC pairing key stored AEAD-encrypted (not plaintext)");
    // Tampered or raw plaintext pairing record must fail closed.
    pair_rec[20] ^= 1;
    CHECK(atc_attempts_left(&left) == SE_ERROR, "tampered atecc_pair record rejected");
    pair_rec[20] ^= 1;
    int saved_len = pair_rec_len;
    uint8_t saved_rec[128];
    memcpy(saved_rec, pair_rec, (size_t)saved_len);
    memcpy(pair_rec, pair_key, 32);
    pair_rec_len = 32;
    CHECK(atc_attempts_left(&left) == SE_ERROR, "plaintext atecc_pair record rejected");
    memcpy(pair_rec, saved_rec, (size_t)saved_len);
    pair_rec_len = saved_len;

    // Non-destructive preflight on fresh chip keeps bootstrap key intact.
    uint8_t boot_orig[32];
    memcpy(boot_orig, chip.slot[ATC_SLOT_RESET], 32);
    CHECK(atc_check_reset(R) == SE_OK && memcmp(chip.slot[ATC_SLOT_RESET], boot_orig, 32) == 0,
          "fresh chip preflight succeeds without overwriting bootstrap key");

    CHECK(atc_bind_state() == SE_BIND_FRESH, "locked chip holding unbound bootstrap key reports SE_BIND_FRESH");
    CHECK(atc_attempts_left(&left) == SE_OK && left == 10, "fresh chip: 10 attempts (got %u)", left);
    CHECK(atc_provision(A, 10, R, s1) == SE_OK, "provision PIN A on a fresh chip (binds reset key R)");
    CHECK(!memcmp(chip.slot[ATC_SLOT_RESET], R, 32), "slot 5 now holds R");
    CHECK(atc_bind_state() == SE_BIND_BOUND, "chip bound to reset key R reports SE_BIND_BOUND");
    CHECK(atc_check_reset(R) == SE_OK && atc_check_reset(R2) == SE_BOUND && !memcmp(chip.slot[ATC_SLOT_RESET], R, 32),
          "bound chip preflight accepts R, rejects R2, leaves slot 5 intact");
    CHECK(atc_release(A, s, &left) == SE_OK && !memcmp(s, s1, 32) && left == 9, "right PIN: secret (9 left until refilled)");
    CHECK(atc_refill(R) == SE_OK && atc_attempts_left(&left) == SE_OK && left == 10, "refill with R: 10 again");
    CHECK(atc_refill(R2) == SE_BOUND, "refill with another key refused");
    CHECK(atc_release(A, s, &left) == SE_OK && atc_refill(R) == SE_OK && atc_release(A, s, &left) == SE_OK && !memcmp(s, s1, 32),
          "right PIN twice in a row (libtropic example's off-by-one class)");
    atc_refill(R);
    uint32_t c0 = chip.counter;
    CHECK(atc_release(W, s, &left) == SE_WRONG_PIN && left == 9, "wrong PIN: 9 left (got %u)", left);
    int zero = 1;
    for (int i = 0; i < 32; i++)
        zero &= s[i] == 0;
    CHECK(zero, "wrong PIN: secret buffer zeroed");
    CHECK(chip.counter == c0 + 1, "wrong PIN spent exactly one count");

    CHECK(atc_provision(B, 10, R2, s2) == SE_BOUND, "set up with other words' key: refused");
    CHECK(atc_release(A, s, &left) == SE_OK && !memcmp(s, s1, 32), "...and PIN A still works");
    CHECK(atc_provision(B, 10, R, s2) == SE_OK && memcmp(s1, s2, 32), "new PIN with the same key (no old PIN needed): new secret");
    CHECK(atc_release(A, s, &left) == SE_WRONG_PIN, "old PIN A no longer works");
    CHECK(atc_release(B, s, &left) == SE_OK && !memcmp(s, s2, 32) && atc_refill(R) == SE_OK, "PIN B releases the new secret");

    // Counter use per unlock is bounded (it has ~2M counts for the chip's life).
    uint32_t before = chip.counter;
    for (int i = 0; i < 50; i++)
        atc_release(B, s, &left), atc_refill(R);
    CHECK((chip.counter - before) <= 50u * (10 + 31), "50 unlocks used %u counts (<= 41 each)", chip.counter - before);

    // Secrets never cross the bus in clear.
    CHECK(!contains(chip.bus, chip.bus_len, s2, 32) && !contains(chip.bus, chip.bus_len, B, 32) &&
              !contains(chip.bus, chip.bus_len, A, 32) && !contains(chip.bus, chip.bus_len, pair_key, 32) &&
              !contains(chip.bus, chip.bus_len, R, 32),
          "no PIN proof, secret, pairing key or reset key on the bus in clear (%zu bytes seen)", chip.bus_len);

    // Power cut at every step of a wrong-PIN attempt: never a free CheckMac.
    int free_guesses = 0;
    for (int cut = 0; cut < 12; cut++) {
        uint32_t cnt = chip.counter;
        int cm = chip.checkmacs;
        chip.commands = 0;
        chip.cut_after = cut;
        atc_release(W, s, &left);
        chip.cut_after = -1;
        if (chip.checkmacs > cm && chip.counter == cnt)
            free_guesses++;
        atc_release(B, s, &left);  // refill
        atc_refill(R);
    }
    CHECK(free_guesses == 0, "power cut at each of 12 steps: no CheckMac without a spent count");

    // Lockout: 10 wrong PINs and the chip refuses even the right PIN...
    se_rc_t rc = SE_OK;
    for (int i = 0; i < 10; i++)
        rc = atc_release(W, s, &left);
    CHECK(rc == SE_LOCKED && left == 0, "10th wrong PIN: locked");
    CHECK(atc_release(B, s, &left) == SE_LOCKED, "locked: right PIN refused too");
    CHECK(chip.counter >= match_of(), "locked: counter reached the match value");
    CHECK(atc_provision(A, 10, R2, s1) == SE_BOUND, "locked: other words can't reset it");
    // ...but it isn't bricked: the recovery words' key sets it up again.
    CHECK(atc_provision(A, 10, R, s1) == SE_OK && atc_release(A, s, &left) == SE_OK && !memcmp(s, s1, 32),
          "locked: re-provisioned with the reset key, new PIN works (not bricked)");

    // Wipe: destroys the secret without the PIN; the reset key still sets it up again.
    CHECK(atc_wipe() == SE_OK, "wipe");
    CHECK(atc_release(A, s, &left) == SE_LOCKED, "after wipe: right PIN reports the secret gone");
    CHECK(atc_provision(B, 10, R, s2) == SE_OK && atc_release(B, s, &left) == SE_OK, "after wipe: set up again with the reset key");

    // Re-pair slots 1 and 2 with a brand-new MCU pairing key via reset key R.
    uint8_t new_pair[32];
    memset(new_pair, 0x3C, 32);
    CHECK(atc_repair(R2, new_pair) == SE_BOUND, "re-pair with wrong reset key refused");
    CHECK(atc_repair(R, new_pair) == SE_OK && atc_release(B, s, &left) == SE_OK && !memcmp(s, s2, 32),
          "re-pair with R updates slots 1 & 2 and secret still releases");

    // Regression: a 1-byte 0x00 status frame in reply to a 32-byte data command
    // must NEVER succeed with uninitialized output bytes (caught by Clang Static Analyzer).
    uint8_t junk[32];
    memset(junk, 0xCC, sizeof(junk));
    chip.force_status_zero = true;
    CHECK(atecc_wake() == ATECC_OK, "status-zero glitch: wake");
    CHECK(atecc_random(junk) != ATECC_OK, "status-zero glitch: atecc_random fails closed");
    CHECK(atecc_read32(ATECC_ZONE_DATA, ATC_SLOT_MATCH, junk) != ATECC_OK,
          "status-zero glitch: atecc_read32 fails closed");
    atecc_sleep();
    chip.force_status_zero = false;

    // Regression: power cut mid-refill (after Slot 6 CountMatch is raised, before Counter 0
    // finishes advancing) must immediately burn the surplus closed on the very next wake!
    {
        uint32_t old_match = match_of();
        uint32_t big_match = old_match + 64;
        atecc_calc_match(big_match, chip.slot[ATC_SLOT_MATCH]);
        chip.slot[ATC_SLOT_MATCH][8] = 10;
        CHECK(match_of() - chip.counter > 10, "surplus test setup: hardware attempts > 10");
        CHECK(atc_attempts_left(&left) == SE_OK && left == 10 && match_of() - chip.counter == 10,
              "power-cut refill surplus: next wake burns Counter 0 back to <= 10 hardware attempts");
    }

    // Regression: torn Slot 6 EEPROM write fails normal unlock closed, yet 24-word recovery
    // (atc_check_reset + atc_provision) still succeeds and rewrites Slot 6 cleanly.
    {
        chip.slot[ATC_SLOT_MATCH][0] ^= 0xFFu;  // break redundant CountMatch copy
        CHECK(atc_release(B, s, &left) == SE_ERROR, "torn Slot 6: normal release fails closed");
        CHECK(atc_check_reset(R) == SE_OK, "torn Slot 6: atc_check_reset still verifies reset key");
        CHECK(atc_provision(B, 10, R, s2) == SE_OK && atc_release(B, s, &left) == SE_OK && !memcmp(s, s2, 32),
              "torn Slot 6: re-provisioning with R repairs Slot 6 cleanly");
    }

    // Atomic seed rebind: atc_rebind rotates Slot 5 directly from R to R2 without ever
    // resting in an unbound flash-only state (SWD mass-erase safe!).
    {
        CHECK(atc_rebind(R2, R) == SE_BOUND, "atc_rebind with wrong old reset key R2 refused");
        CHECK(atc_bind_state() == SE_BIND_BOUND, "chip stays bound after wrong-key atc_rebind");
        CHECK(atc_wipe() == SE_OK && atc_rebind(R, R2) == SE_OK, "atc_wipe + atomic atc_rebind(R -> R2) succeeds");
        CHECK(atc_bind_state() == SE_BIND_BOUND, "after atc_rebind: chip stays bound directly to R2 (zero unbound window)");
        CHECK(atc_check_reset(R) == SE_BOUND && atc_check_reset(R2) == SE_OK, "old R refused, new R2 accepted");
        CHECK(atc_provision(A, 10, R2, s1) == SE_OK && atc_release(A, s, &left) == SE_OK && !memcmp(s, s1, 32),
              "after atc_rebind: brand-new seed key R2 provisions and releases cleanly");
    }

    // No chip at all: must fail closed (SE_BIND_UNKNOWN, never SE_BIND_FRESH).
    memset(&chip, 0, sizeof(chip));
    chip.cut_after = -1;
    CHECK(atc_bind_state() == SE_BIND_UNKNOWN, "no chip: atc_bind_state fails closed (SE_BIND_UNKNOWN)");
    CHECK(atc_release(A, s, &left) == SE_ERROR && atc_attempts_left(&left) == SE_ERROR, "no chip: clean errors");

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
