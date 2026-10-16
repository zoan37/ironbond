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
pin_i  = HMAC-SHA256(P, "clearsign/se-pin/" || i)       a different PIN proof for each chip
s_i    = SE_i.release(pin_i)                   over the encrypted session; a wrong pin_i spends an attempt on that chip
k_seed = HKDF-SHA256(ikm = s1 || s2 || s3 || SAES_wrap(dhuk, P), info = "clearsign/seed-key/v1")
entropy = AES-256-GCM-decrypt(k_seed, blob)    tag failure = corrupted blob or a wrong secret
```

Then zeroize `P`, `pin_i`, `s_i` and `k_seed` immediately. Keep `entropy` only for the
signing session, then zeroize it too.

Why each piece is there:
- **A per-chip PIN proof (`pin_i`):** no chip ever sees what another chip checks, so a
  compromised chip can't help brute-force the others.
- **All three secrets in the KDF:** breaking any one or two chips yields nothing.
- **`SAES_wrap(dhuk, P)`:** moving the flash (blob, salt) and the three SEs to another
  STM32 still fails, because the key needs this exact MCU.
- **The PIN stretch is not the security boundary.** A 6–8 digit PIN can't resist an
  offline attack on its own (research report, rank 8); the SE retry counters are what
  make a short PIN safe. The stretch only slows online guessing a little.

## Retry counters

- **A budget of 10 wrong PINs,** enforced by **each** SE independently: every chip counts
  its own failures and destroys its secret at the limit.
- **Order and timing:** the MCU asks SE1, then SE2, then SE3, and stops at the first
  failure, so a wrong PIN normally burns an attempt only on SE1. An attacker who skips
  the MCU and goes straight at SE2 or SE3 meets their own counters.
- **On success,** every chip's counter resets.
- **The screen shows the attempts left** (the minimum across the chips) before each
  entry, and warns hard at 3 left.
- **When the budget runs out,** the chips destroy their secrets, the blob becomes useless,
  and the user restores from the 24 words. This is by design.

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
