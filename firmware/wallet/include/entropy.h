// Seed entropy: health checks on raw RNG output, and mixing every source.
//
// Lesson from the 2026 commercial hardware wallet incident: a build quietly swapped the hardware
// RNG for a weak PRNG, and no statistical test can spot a PRNG. So:
//   - dice are mandatory: 99 rolls give ~256 bits even if every chip RNG is broken;
//   - every chip source is mixed in too, and each must pass the health tests;
//   - any failure is an error the user sees. There is no fallback path.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define ENTROPY_MIN_DICE 99      // 99 * log2(6) = 255.9 bits
#define ENTROPY_SAMPLE_LEN 1024  // raw bytes to draw from each chip RNG
#define ENTROPY_MAX_SOURCES 4

typedef enum {
    ENTROPY_OK = 0,
    ENTROPY_ERR_DICE_FEW,     // fewer than ENTROPY_MIN_DICE rolls
    ENTROPY_ERR_DICE_BAD,     // a character other than 1-6
    ENTROPY_ERR_NO_SOURCE,    // no chip RNG given
    ENTROPY_ERR_SHORT,        // a source gave less than ENTROPY_SAMPLE_LEN bytes
    ENTROPY_ERR_REPEAT,       // health: same byte repeated too often in a row
    ENTROPY_ERR_PROPORTION,   // health: one value too common in a window
    ENTROPY_ERR_DICE_PATTERN, // dice input doesn't look like real rolls
} entropy_err_t;

typedef struct {
    const char *name;  // "mcu", "tropic01", "atecc608"
    const uint8_t *data;
    size_t len;
} entropy_source_t;

// SP 800-90B-style repetition count and adaptive proportion tests, sized for
// a 2^-20 false-alarm rate assuming >= 2 bits of entropy per byte. They catch
// stuck or badly broken sources; they cannot catch a PRNG (see above).
entropy_err_t entropy_health_check(const uint8_t *s, size_t len);

// Two stages, so the result is verifiable offline:
//   device = SHA-256("clearsign/device-entropy/v1" || each source (name, length, bytes))
//   seed   = SHA-256("clearsign/seed-entropy/v2" || device || u32 rolls || dice)
// The device shows `device` as 24 BIP39 words before mixing; with those words and
// the dice, tools/verify_seed.py recomputes the seed. A device that skipped its
// RNG, or ignored the dice, gets caught.
entropy_err_t entropy_device(const entropy_source_t *src, size_t n, uint8_t device[32]);
entropy_err_t entropy_final(const uint8_t device[32], const char *dice, uint8_t out[32]);

// Rejects input that doesn't look like real dice: any face appearing < 3 times
// in 99+ rolls, or a run of 8+ identical rolls. (Real rolls fail this with
// probability around 1e-4; typing "1111..." or "123456..." fails it.)
entropy_err_t entropy_dice_sanity(const char *dice);

// Both stages in one call.
entropy_err_t entropy_mix(const entropy_source_t *src, size_t n, const char *dice, uint8_t out[32]);

const char *entropy_strerror(entropy_err_t e);
