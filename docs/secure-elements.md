# Secure element libraries and drivers

> **Status (2026-10-15):**
> - **TROPIC01:** the driver works end to end against Tropic Square's official chip model
>   (`firmware/se/se_tropic01.c`; 17/17 checks in `firmware/tests/test_tropic01.c`).
>   No hardware yet.
> - **ATECC608 and OPTIGA Trust M:** the libraries are being vetted (below). Neither
>   vendor ships a simulator, so their drivers will be compile-only until the parts arrive.

This is the hardware side of `docs/key-storage.md`. Each SE driver implements the same
three calls as the software model (`firmware/wallet/soft_se.c`):
- provision(proof, max_attempts) → secret
- release(proof) → secret, attempts left
- attempts_left

## How a vendor library gets in

silent-PRNG 2026 bug was the wrong code linked into a device image, so every SE
library goes through the same steps as the rest of `third_party/`:

1. **Pin a tagged commit at least two weeks old.**
2. **Read the code we compile,** looking for:
   - sockets, files, `malloc`
   - `rand()` or time-seeded randomness
   - logging of secrets
   - anything that phones home
3. **Vendor only the files we build** through `tools/vendor.py`, which records each
   file's SHA-256 in `third_party/MANIFEST.sha256`. A CTest checks the manifest on
   every run.
4. **Never let a test-only port reach a device image.** `tools/check_firmware.sh`
   rejects an image with simulator code in it.

## TROPIC01: libtropic v4.1.0

**Pinned and vendored:**
- Commit `0aa7e8873f08b0727138b7887b942268afca468a`, Clear BSD license.
- Only the core plus the pieces we need: `include/`, `src/`, the `trezor_crypto`
  crypto backend (CAL), the POSIX TCP port (tests only), and the model config.
- v4.2.0 (2026-10-02) is too new to pin.

**What the review found:**
- **The core opens no sockets or files and makes no allocations.** Its only randomness
  is `lt_port_random_bytes`, which our port supplies.
- **The POSIX TCP port uses `rand()`.** That's fine for talking to the model, and the
  port is built only for host tests (`tropic_tcp`, never when cross-compiling).
- **Logging is compiled out** (`LT_LOG_ENABLE_*=0`).
- **Secrets are wiped** with `explicit_bzero` where libc has it (detected at configure
  time). This silences libtropic's "insecure memzero" warning on host and U585.
- **Crypto goes through trezor-crypto,** which we already vendor (same pinned commit),
  plus its AES-GCM. `shim/hasher.h` is our 20-line SHA-256-only stand-in for
  trezor's `hasher.h`, so we don't vendor the rest of its hash zoo.

### PIN scheme: MAC-and-Destroy

This follows Tropic Square's PIN verification scheme (app note ODN_TR01_app_002) and
the shape of libtropic's `mac_and_destroy` example. Each M&D slot is a keyed one-way
function inside the chip. Calling it with the wrong input destroys the slot's key, and
nothing outside the chip can recompute it.

**Provision:**

| Value | How it's made |
|---|---|
| `s` | SHA-256(chip TRNG ‖ MCU TRNG) |
| `t` | HMAC(s, 0x00), tag |
| `u` | HMAC(s, 0x01), re-init input |
| `v` | HMAC(0, proof), from the PIN proof |
| `w_i` | for each slot `i` < max: M&D(u), then M&D(v) |
| `c_i` | s ⊕ HMAC(w_i, proof) |
| R-memory slot 510 | {counter, c_0..c_n, t} |
| returned secret | HMAC(s, "2") |

**Release:**
1. **Decrement the counter in R-memory first.** A power cut can't buy a free guess.
2. **M&D(v) on the current slot.**
   - A wrong `v` destroys that slot.
3. **Recover and check:** recover `s` and check `t`.
4. **If the tag matches,** re-initialize every slot used since the last success, then
   restore the counter.

**Why this holds:**
- **The R-memory record is useless on its own.** Each `c_i` needs `w_i`, which only the
  chip can produce, and only once per wrong guess.
- **A malicious host can't get extra guesses.** Every `v` it tries spends a slot, and
  slots don't come back without `u`, which needs `s`.

**Upstream bug found while testing.** libtropic's example re-initializes slots with
`x < MACANDD_ROUNDS - 1`. That skips the last slot, so after one successful unlock with
all attempts left, the **next correct PIN is rejected**. Checked against the model:
three of our checks fail with that bound. The bug is still in v4.2.0. Our driver uses
`x < max`. (Not reported upstream yet.)

### Testing without hardware

`tools/run_with_tropic01_model.py` runs Tropic Square's model
(`ts-tvl` 2.5 from PyPI, wheel SHA-256
`c51c5dd35a6e075d9dd71c17abba53f4669d54cb4b96500295ee279a9c192ed2`):
- It runs from a scratch virtualenv, never vendored.
- It starts the model on a free port, runs the test, and stops the model afterwards.

The CTest `tropic01_model` only exists when CMake is given `-DTVL_VENV=<venv>`.

### Before real hardware

- **Development uses factory pairing slot 0 with libtropic's published SH0 key.**
  That key is public, so anyone holding the chip can open a session. The M&D scheme
  stays safe even so, but production must:
  - write our own pairing key to slot 1 (private half wrapped under the U585's DHUK);
  - only then invalidate slot 0.

  **Never invalidate slot 0 on a dev board.**
- **Don't write the irreversible I-config bits.**
- **The SPI port still needs writing** for the ESP32 and U585 (`lt_port_*`), plus the
  `se_*` dispatch from `soft_se.c` to the real chip.
