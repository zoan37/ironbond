# Key storage: PIN + three secure elements

> **Status (2026-10-15): implemented against a software model of the secure elements.**
> Built: `firmware/wallet/keystore.c`, `soft_se.c`, `hkdf.c`, with tests in
> `firmware/tests/test_keystore.c`, plus UI in `firmware/ui/security.c` and `pinflow.c`.
> It runs in the simulator and on the ESP32 (NVS flash). Differences from the text below:
> - **The blob uses ChaCha20-Poly1305 (RFC 8439)**, not AES-GCM. It's constant-time in software
>   and works on every port. Hardware AES on the U585 is optional later.
> - **PIN stretch:** PBKDF2-HMAC-SHA256, 10,000 iterations (tune on the U585).
> - **The software SE spends the attempt before checking** (and persists it), so a power cut
>   can't buy a free guess. The real chips must behave the same way.
> - **Remember the passphrase:** optional at PIN setup; stored inside the encrypted blob.
> - **Device binding is simulated** on the simulator and ESP32 (`hw_device_bind_is_hardware()`
>   is false). The real binding is the U585's SAES hardware-unique key.

Design for keeping the seed on the device: PIN-protected, needing all three secure
elements (TROPIC01, OPTIGA Trust M, ATECC608) plus the STM32U585 itself. Written
before any chip is configured, because several chip settings are **permanent**.
Items marked **VERIFY** are from memory of the chip docs and must be checked against
the datasheets and SDKs before use.

## What this protects (and what it doesn't)

| Threat | Covered? |
|---|---|
| Stolen device, attacker has lab tools | **Yes.** The seed needs the PIN, all three SE secrets and this MCU's hardware key. Each SE limits PIN attempts on its own. |
| Bus sniffing / interposer between MCU and SEs | **Yes.** Every MCU↔SE link is an encrypted, paired session. |
| One SE vendor backdoored or broken in a lab | **Yes.** The other two still hold their secrets and counters. |
| Device lost, broken, or a chip dies | **Yes,** by restoring from the 24-word backup. The device copy is a convenience, not the only copy. |
| Malicious or buggy firmware running while unlocked | **No.** It sees the seed. Countered elsewhere: signed firmware, anti-rollback, anti-exfil signing (done, `docs/anti-exfil.md`), reproducible builds. |
| Coercion ("wrench attack") | Partly: optional duress PIN (below). Real defense is on-chain (time-locks, multisig). |

## Secrets

| Where | What | Notes |
|---|---|---|
| MCU flash | `blob`: the encrypted seed entropy (32 bytes, not the BIP39 seed; a passphrase is applied at unlock time) | AES-256-GCM |
| MCU (SAES) | `dhuk`: hardware-unique key derived inside the STM32U585 | Never readable by software; binds the blob to this chip (**VERIFY** SAES DHUK usage in RM0456) |
| TROPIC01 | `s1`, 32 random bytes | Released only after its PIN check |
| OPTIGA Trust M | `s2`, 32 random bytes | Released only after its PIN check |
| ATECC608 | `s3`, 32 random bytes | Released only after its PIN check |
| Nowhere | the PIN | Only derived values are stored |

## Unlock

```
P      = stretch(PIN, salt)                    salt stored with the blob; stretch tuned to ~0.5 s on the U585
K      = SAES_wrap(dhuk, P)                    this MCU's hardware key (blob v3)
pin_1  = HMAC-SHA256(K, "clearsign/se-pin/v3/1")
s_1    = SE1.release(pin_1)                    TROPIC01; a wrong PIN spends an attempt here, and only here
pin_2  = HMAC-SHA256(K, "clearsign/se-pin/v3/2" || s_1)
s_2    = SE2.release(pin_2)                    OPTIGA
pin_3  = HMAC-SHA256(K, "clearsign/se-pin/v3/3" || s_1 || s_2)
s_3    = SE3.release(pin_3)                    ATECC608
k_seed = HKDF-SHA256(ikm = s1 || s2 || s3 || SAES_wrap(dhuk, P), info = "clearsign/seed-key/v1")
entropy = ChaCha20-Poly1305-decrypt(k_seed, blob)    tag failure = corrupted blob or a wrong secret
then SE_i.refill(R_i) where needed (ATECC608), R_i = reset key from the entropy (below)
```

Then zeroize `P`, `pin_i`, `s_i` and `k_seed` immediately. Keep `entropy` only for the
signing session, then zeroize it too.

Why each piece is there:
- **Chained PIN proofs.** Each chip's proof needs the secrets of the chips before it.
  So **only SE1 (TROPIC01) can tell whether a PIN guess is right.** Without chaining,
  every chip could confirm a guess on its own; beating the weakest chip's counter would
  reveal the PIN, which then opens the others. TROPIC01 is the right gatekeeper: a wrong
  guess physically destroys a Mac-and-Destroy slot, with no counter to glitch.
  - The later chips still enforce their own limits against an attacker who somehow
    has `s_1` and is guessing PINs.
  - Built 2026-10-15 (blob v2). A v1 blob, with unchained proofs, still opens, and is
    moved to v3 on that unlock.
- **Proofs keyed through the MCU (`K`, blob v3, 2026-10-17).** In v2 the proofs were
  keyed with `P`, from the PIN and the salt alone: whoever saw `pin_1` (a backdoored
  TROPIC01, or something posing as it on the SPI bus) and had the salt could test PIN
  guesses offline, without spending any chip's attempts. With `K`, testing a guess
  needs this MCU's DHUK. v2 blobs keep opening as v2 and move to v3 at the next PIN
  change. Found in an external review (`docs/review-2026-10-codex.md`).
- **TROPIC01's identity key is pinned.** libtropic takes the chip's session key from
  certificates the chip sends, unchecked. The driver stores that key when the chip is
  first set up and refuses any other later, so nothing on the bus can stand in for the
  chip. (Checking the certificate chain against Tropic Square's root is a bring-up
  VERIFY item.)
- **All three secrets in the KDF:** breaking any one or two chips yields nothing.
- **`SAES_wrap(dhuk, P)`:** moving the flash (blob, salt) and the three SEs to another
  STM32 still fails, because the key needs this exact MCU.
- **The PIN stretch is not the security boundary.** A 6–8 digit PIN can't resist an
  offline attack on its own (research report, rank 8); the SE retry counters are what
  make a short PIN safe. The stretch only slows online guessing a little.

## Reset keys: a forgotten PIN never bricks a chip

The OPTIGA and the ATECC608 each hold a **reset key**:
`R_i = HKDF(entropy, "clearsign/se-reset/v1", "se<i>")`. It comes from the recovery
words, not the passphrase, and is never stored in the MCU.

**What only its holder can do:**
- set that chip up again (a new PIN, or after a lockout or wipe);
- reset its attempt counter;
- change the key itself. A fresh chip starts with a value only this MCU knows
  (OPTIGA: zeros, written over the encrypted session; ATECC608: a bootstrap key
  derived from the pairing key), so the first write is unreadable on the bus too.

**What this gives:**
- **Forgotten PIN:** 10 wrong guesses wipe TROPIC01. Restoring the same 24 words
  re-derives the keys, and all three chips are set up again. Nothing needs replacing.
- **A thief without the words can't reset anything,** not even with the MCU broken
  open. Every chip's limit holds, just as if the chips bricked.
- **The cost:** setting the device up with different words needs the old words first.
  Until then the chips refuse with "OTHER WORDS" (`KS_BOUND`). Anyone holding the old
  words already controls those funds.

TROPIC01 needs no reset key. Setting it up again always creates a new secret, so it
can never be used to recover the old one.

## Retry counters

- **A budget of 10 wrong PINs,** enforced by TROPIC01. Thanks to chaining, a wrong PIN
  never reaches the other two.
- **Each SE still keeps its own counter** for anyone who goes around the MCU: an attacker
  with `s_1` guessing PINs at SE2 or SE3 meets those chips' own limits.
- **On success,** TROPIC01 and OPTIGA refill themselves. The ATECC608 is refilled with
  its reset key once the seed is open.
- **The screen shows the attempts left** (the minimum across the chips) before each
  entry, and warns hard at 3 left.
- **When the budget runs out,** the secrets are destroyed and the user restores from the
  24 words (see Reset keys).

## Per-chip mechanism (VERIFY all of this before configuring anything)

- **TROPIC01** (libtropic, SPI):
  - Encrypted session using the factory pairing key slot. **Never invalidate slot 0
    during development.**
  - PIN gating via MAC-and-Destroy. **Done and tested against the chip model:** see
    `docs/secure-elements.md` (`firmware/se/se_tropic01.c`).
  - The scheme's counter and ciphertexts live in R-memory slot 510; `s1` itself is never
    stored.
  - Don't write the irreversible I-config bits.
- **OPTIGA Trust M** (Infineon host library, I2C). **Driver written** (`se_optiga.c`); see
  `docs/secure-elements.md` for what to check on a spare chip:
  - "Shielded connection" (encrypted I2C) with a platform binding secret.
  - `s2` lives in a data object whose read access is gated by an authorization
    reference (HMAC-based) tied to `pin_2`, plus a monotonic counter object that limits
    failures.
  - Use the HMAC/AES paths, not ECDSA (EUCLEAK).
  - Lock lifecycle states only when final (**VERIFY**).
- **ATECC608B** (our own driver, `atecc.c` + `se_atecc.c`; cryptoauthlib only as a test
  oracle). **Driver written;** lockout is permanent on this chip (decision in
  `docs/secure-elements.md`):
  - Encrypted reads with the IO protection key.
  - `s3` lives in a slot readable only after a CheckMac with `pin_3` (multi-SE hardware wallet
    pattern), with a monotonic counter limiting attempts.
  - **The config zone lock is permanent:** write the config, read it back, compare
    against `docs/atecc608-config.md` (to be written), and only then lock. Use the
    spare board first.

## Flash format

```
magic "CSKS" | version u8 | flags u8 | salt[16] | nonce[12] | ciphertext[32] | tag[16] | counter_hint u8
```

- `flags`: has-passphrase-prompt, duress-enabled.
- `counter_hint`: a cached copy of the attempts left, for display only. The SEs are the
  authority.
- Written atomically: write a new copy, verify it, then mark the old one invalid (two
  slots).
- Firmware updates must keep reading old versions.

## Setup order (first boot)

1. **Pair the MCU with each SE:** generate session keys and store the pairing material
   in each chip and in MCU flash, encrypted under the DHUK.
2. **Create the seed** (dice + device randomness; done in `seedflow.c`) and pass the
   backup check.
3. **Pick a PIN** (8+ digits encouraged) and enter it twice.
4. **Generate `s1`, `s2`, `s3` on the device;** each chip stores its own secret plus its
   PIN proof and resets its counter.
5. **Derive `k_seed`,** encrypt the entropy, write the blob, then zeroize everything.
6. **Run a test unlock** before setup finishes.

## Ideas this design makes cheap

- **Duress PIN:** a second PIN whose per-chip secrets unlock a *different* blob holding a
  small decoy wallet, which makes the wrench attack worth less. Nothing on the device
  reveals that a second wallet exists. Optional.
- **Attempts-left honesty:** the device always shows the minimum attempts left across
  chips, so a partial attack (someone burning attempts on one chip directly) shows up
  as an unexpected drop.
- **Chip health check at boot:** ask each SE for a signed challenge response, so a swapped
  or missing chip shows up on the status screen before any PIN is entered.

## Developing it before the hardware arrives

Implement the unlock logic against a **software SE** in the simulator. A small C model
gives each chip a secret, a PIN proof and a counter, behind the same interface the real
drivers will have. That lets us test:
- the KDF
- counter behaviour (wrong PINs, exhaustion, reset on success)
- the blob format and the two-slot writes

all without touching a chip whose configuration can be locked by mistake. Then each
real driver replaces its model, one chip at a time.
