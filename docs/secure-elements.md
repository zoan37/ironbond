# Secure element libraries and drivers

> **Status (2026-10-15):** all three drivers are written; none has met a real chip yet.
>
> | Chip | Library | Driver | Tested against |
> |---|---|---|---|
> | TROPIC01 | libtropic v4.1.0 (vendored) | `se_tropic01.c` | Tropic Square's official chip model: 17/17 |
> | OPTIGA Trust M | optiga-trust-m v5.8.3 (vendored core) + our PAL | `se_optiga.c`, `optiga_pal.c` | PAL crypto vs references, no-chip behavior: 30/30. No simulator exists. |
> | ATECC608 | none: our own ~300-line command layer | `atecc.c`, `se_atecc.c` | cryptoauthlib as an oracle (byte-for-byte), plus a fake chip on the I2C bus: 56/56 |
>
> **Before any chip is configured,** work through the "check on a spare chip" list in each
> section. Several of those settings are permanent.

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
`x < max`. Reported upstream as
[libtropic#577](https://github.com/tropicsquare/libtropic/issues/577), with the fix in
[libtropic#578](https://github.com/tropicsquare/libtropic/pull/578) (verified with their
own example against their model).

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

## OPTIGA Trust M: Infineon host library release-v5.8.3

**Pinned and vendored:**
- Commit `03a3ebe8e87216cb60b8572eafa1e46c13fb87fb` (2026-09-17), MIT license.
- Only `src/` and `include/` (43 files).
- Not vendored:
  - Infineon's platform ports (PALs), examples and docs. Those docs are CC-BY-NC-ND,
    a non-commercial license that **does not cover any code we ship**.
  - `external/mbedtls`.

**What the review found:**
- **About 11.7k lines.** It allocates only through the PAL (`pal_os_calloc`), and its
  only randomness comes from the chip.
- **Logging can be compiled out entirely,** and is.
- **Feature subsets don't build upstream.** `hmac_verify` needs the symmetric/HMAC family
  enabled together, so `clearsign_optiga_config.h` enables that family. Everything else
  is off: ECC, RSA, HKDF and logging.

**Our platform layer (`firmware/se/optiga_pal.c`):**
- **Single-threaded and polled,** on our `hw_` layer.
- **I2C completes synchronously,** as in Infineon's Linux PAL.
- **Timer events fire from `optiga_pal_poll()`.**
- **No heap:** a 4-slot static pool, wiped when freed.
- **The encrypted I2C link ("shielded connection")** needs TLS-PRF-SHA256 and
  AES-128-CCM. We implement both on trezor-crypto, which is already vendored and now
  also builds its `aesccm.c`. Test vectors:
  - PRF: against an independent Python implementation of RFC 5246.
  - CCM: against pyca/cryptography 44.0.0, run from a scratch venv
    (`tools/gen_optiga_vectors.py`).
  - Also tested: a bad MAC is rejected and no plaintext comes out.
- **The platform binding secret** (it pairs this MCU with this OPTIGA) is stored as
  `optiga_pbs` in MCU storage. That storage is DHUK-encrypted on the U585.

### PIN scheme (`se_optiga.c`)

This is Infineon's "HMAC verify with authorization reference" use case, the same
mechanism Trezor Safe 3/5 build on.

| Object | Holds | Access |
|---|---|---|
| F1D0 (AUTOREF) | PIN proof | Execute: Luc(E120) AND Conf(E140). Change: Auto(F1D0) AND Conf(E140). Read: never |
| E120 (counter) | attempts used / max | Change: Auto(F1D0) AND Conf(E140) |
| F1D1 | the secret | Read: Auto(F1D0) AND Conf(E140). Change: Conf(E140) |
| E140 | platform binding secret | pairs the MCU with this chip |

**Release:**
1. Read the counter.
2. Spend one attempt (`update_count`).
3. The chip sends a random challenge `r`; the MCU sends HMAC(proof, r ‖ label).
4. `hmac_verify` sets the "auto" state.
5. Read F1D1.
6. Reset the counter, then clear the auto state.

Every call runs with full shielded-connection protection.

### OPTIGA: check on a spare chip

1. **Does a Luc-gated `hmac_verify` advance E120 by itself?** If it does, a wrong PIN
   costs two, so remove the explicit `update_count`.
2. **Is metadata still rewritable while LcsO is "creation"?** Provisioning relies on
   it. Production then sets LcsO = operational, which is irreversible and not done
   by this driver.
3. **E140's default access:** does it allow the first, unprotected pairing write?
4. **The exact error code for a wrong HMAC.** The driver treats any device error as a
   spent attempt, which is safe either way.

## ATECC608: our own driver, cryptoauthlib only as a test oracle

We reviewed cryptoauthlib v3.8.0 (commit `d49c7d57`, 2026-05-14) and **chose not to ship it:**
- **License:** use is limited "exclusively with Microchip products". That is
  redistributable and fine for an ATECC608, but not open source, and every other
  shipped dependency is.
- **Size:** the subset we'd compile (calib, basic, HAL, host) is about 20k lines, for
  8 commands.
- **Precedent:** commercial hardware wallet writes its own ATECC608 driver.

The review itself found nothing suspicious. Its `rand`/`time` hits were comments and
timing tables, and allocation goes through `hal_malloc`, which `ATCA_NO_HEAP` disables.

**What we wrote instead:**
- `atecc.c`: wake, CRC-16, packets, NACK polling, and the commands Info, Read, Random,
  Nonce, GenDig, CheckMac, Write and Counter.
- **There is deliberately no Lock command.** Locking is permanent, so it belongs in a
  separate bring-up tool, run after the config has been checked.
- **The host-side arithmetic** (Nonce TempKey, GenDig, CheckMac response, encrypted
  Write data and MAC, counter-match encoding) matches cryptoauthlib byte for byte.
  `tools/gen_atecc_vectors.c` compiles the pinned library out of tree as an oracle.

### PIN scheme (`se_atecc.c`)

This is multi-SE hardware wallet style; the slot map is in `se_atecc.h`.

**Release:**
1. Spend counter 0.
2. Random Nonce, then CheckMac on the proof slot.
3. Encrypted read of the secret, keyed by the pairing key.
4. Refill.

**Refill:**
- The counter-match value must be a multiple of 32. After a correct PIN the driver:
  - raises the match to the next multiple of 32 that leaves room for `max` tries;
  - then advances counter 0 to `match − max`.
- Writing the match first only ever adds tries, and only after a correct PIN, so a power
  cut between the two steps gains an attacker nothing.
- Cost: at most `max` + 31 counts per unlock, so the counter's ~2M counts last over 50k
  unlocks.

**`firmware/tests/test_atecc.c` runs the whole scheme against a fake ATECC608.** The fake
speaks the real wire protocol and enforces the access rules we assume. The tests check:
- right/wrong PIN and refill;
- two correct PINs in a row;
- PIN change, including a refused one;
- lockout;
- wipe;
- no proof, secret or pairing key ever appears on the bus in clear;
- a power cut at every step never yields a CheckMac without a spent count.

**The test can fail:** removing the "spend first" increment makes 8 checks fail.

### Postponed (2026-10-15): ATECC608 lockout, and chaining the PIN proofs

Nothing is locked on any chip yet, so this can wait. To pick it up later:
- **The PIN-guess limit is only as strong as the weakest chip in the PIN gate.** Each
  chip's check tells an attacker whether a guess was right, so beating one chip's
  counter yields the PIN, which then opens the other two.
- **Chaining the proofs fixes that:** `pin₂ = H(PIN, s₁)`, `pin₃ = H(PIN, s₁, s₂)`.
  - Only TROPIC01, whose Mac-and-Destroy has no counter to glitch, can confirm a guess.
  - A forgotten PIN only ever reaches TROPIC01, so the ATECC could be made
    MCU-resettable without weakening anything.
- **The cost:** the keystore's key derivation changes, so existing setups need
  re-provisioning.

Until then the design below stands. Note that with unchained proofs, a forgotten PIN
also strands the ATECC608: re-provisioning it needs the old proof.

### ATECC608 lockout is permanent

When counter 0 reaches the match value, the proof slot stops working, and nothing can
ever raise the match again (that needs the PIN). So after 10 wrong PINs this chip is
finished: the device can't be re-provisioned without replacing the ATECC608. This is
how commercial hardware wallet bricks. The two options:
- **Keep it:** the chip is cheap and socketed on the dev board.
- **Make the MCU's pairing key able to reset it:** recoverable, but then this chip's
  limit holds only while the pairing key stays secret.

TROPIC01 and OPTIGA can be re-provisioned after a lockout. ATECC608 cannot.

### ATECC608: check on a spare chip (the config lock is permanent)

1. **Does ReqAuth (AuthKey = 3) on slot 4 gate encrypted reads?**
2. **Does ReqAuth leave writes alone?** Wipe relies on that.
3. **Does a CheckMac on a LimitedUse slot advance counter 0 by itself?**
4. **Does the authorization survive the Nonce + GenDig that follow it?**
5. **Is the bus at 100 kHz?** The wake pulse needs SDA low for more than 60 µs.
6. **Write `docs/atecc608-config.md`** with the exact config bytes:
   - SlotConfig and KeyConfig for slots 1, 3, 4 and 6;
   - CountMatch = slot 6, enabled.

   Read them back, compare, and only then lock (config zone, then data zone).
7. **The bring-up state:**
   - slot 1 = pairing key, slot 3 = zeros, slot 4 = zeros;
   - slot 6 = match 32 followed by max 10;
   - counter 0 advanced to 22.
