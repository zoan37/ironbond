# Fault injection: testing the glitch defences

> **Status (2026-10-15):** software fault simulation (`tools/faultsim.py`) runs on
> the approval logic and the bootloader's image check. Both are hardened: **0
> single-glitch weak spots in ~5,600 simulated glitches, down from 9 weak
> instructions.** Hardware glitching comes later with the Tang Nano 20K.

## Why

Hardware wallets built on general-purpose MCUs have repeatedly been broken by
glitching: a short dip in the supply voltage (or an EM pulse) makes the CPU skip
or corrupt one instruction at just the right moment. Trezor One's flash
protection fell this way, and STM32 read-out protection has been bypassed the
same way many times. Every security check is ultimately a conditional branch,
and skipping one branch is often enough. Our secure elements are certified
against this; the U585 and our code are not, so we test them.

## Software simulation (built)

`tools/faultsim.py` does what Riscure's open-source FiSim does:
1. Compile the real firmware code that must refuse things for the Cortex-M33,
   with the same `-Os` as the firmware.
2. Run an attack scenario in the Unicorn CPU emulator. The **golden run** must
   refuse.
3. Re-run it once for **every instruction executed** in the code under test,
   skipping exactly that instruction (the single-glitch model).
4. Report every run that ends in "accepted", with its source line. Runs that
   crash or hang count as *detected*: on the device they halt or reset.

| Scenario | Code under test | Must |
|---|---|---|
| `fs_approve_no_press` | `signflow_tick` / `signflow_start` | never approve while no button is pressed |
| `fs_approve_danger_tap` | same | never approve a DANGER request on a tap without the 3 s hold |
| `fs_boot_foreign_keys` | `fw_verify`, `secp256k1_schnorrsig_verify`, `secp256k1_xonly_pubkey_parse`, `memcmp` | refuse an image signed by other keys |
| `fs_boot_one_signature` | same | refuse an image with 1 of the 2 required signatures |
| `fs_boot_tampered` | same | refuse a payload that doesn't match its hash |
| `fs_boot_downgrade` | same | refuse a version below the anti-rollback minimum |

Run it: `/tmp/vec/bin/python tools/faultsim.py` (needs `unicorn==2.1.4` in the scratch
venv and arm-none-eabi-gcc).
- It uses every core: about 40 s on this laptop; a Beelink SER8 or DGX Spark is faster.
- `--fwimage OLD.c` checks another version of the verifier, for before/after comparisons.

## Findings and fixes

**Approval logic (`firmware/ui/signflow.c`), before:** 2 weak instructions. In
`fs_approve_no_press`, 79 of 697 single skips approved with no button pressed:
- skipping the branch of `if (!ok_pressed) return FLOW_ACTIVE;`
- skipping the `switch (stage)` jump

**After hardening (`firmware/ui/include/fault.h`):** 0 of 1,600 skips approve
across both scenarios; about 20% are now detected and halt. The rules:
- **Every check on the way to approval is made twice**, through `volatile` reads
  (`fh()`) the compiler can't merge. Skipping one branch leaves the other.
- **Outcomes are far apart in bits** (`FLOW_APPROVED = 0x5AC3A55A`, not `1`), so a
  corrupted register doesn't become "approved".
- **Approval latch:** `signflow_approval()` is set at the one place approval
  happens and cleared on every new request.
- **Gate before every key use:** `REQUIRE_APPROVED` in `host.c` re-checks both the
  returned value and the latch right before every key is used to sign (EVM,
  Hyperliquid, permits, messages, PSBT, Solana, the anti-exfil reveal). A
  mismatch calls `fault_detected()`, which halts.

**Bootloader image check (`firmware/boot/fwimage.c`), before:** 7 weak instructions.
- One skip at the format check accepted an image signed by **other keys**.
- One skip at the threshold check accepted **1 of 2 signatures**.
- One skip **inside `memcmp`** accepted a **tampered payload**.
- Two skips at the version check allowed a **downgrade**.

The first hardening attempt (run the whole check twice) still had 4 weak
instructions. The simulator showed why, in the compiled code:
- The compiler loaded `FW_VALID` into one register and reused it for both checks.
  Skipping that one load made both checks compare the result with itself.
- Success was the number 0, so skipping the `mov r0, #-1` on a failure path
  returned "valid".

**After:** 0 of ~4,000 skips accepted.
- `fw_check` runs twice, always.
- Each result is compared against its **own constant read from memory**, one of
  them inverted.
- `fw_verify` returns `FW_VALID` (`0x6A95C33C`), computed as `r1 ^ r2 ^ FW_VALID`.
  It's only valid when both runs agreed, not set by a branch.
- Callers must compare with `FW_VALID`, never with zero.

Lesson: hardening has to be checked on the **compiled** code. Source that looks
doubled can compile to a single point of failure.

## Limits

- The single-skip model is the most common glitch effect. The simulator doesn't
  model corrupted register values, multiple glitches, or skipped instructions in
  code outside the listed functions.
- `host.c`'s gate is hardened by construction but not simulated yet: the harness
  doesn't build the whole request path for ARM.
- Real hardware behaves less tidily. Glitch the real board too: Tang Nano 20K +
  MOSFET on the U585's core supply, once it's wired.

# Constant time: no secret-dependent branches or memory addresses

> **Status (2026-10-15):** `constant_time` runs in ctest (valgrind). 0 reports;
> a canary test proves it catches a leak.

## Method

`firmware/tests/test_ctime.c` is the same method as libsecp256k1's ctime test:
1. Run every operation that touches a secret under valgrind, with the secret
   marked *uninitialized*. memcheck then reports any branch or memory address
   that depends on it, which is exactly a timing or power side channel.
2. Values that are **public by design** are declassified (`ct_declassify` in
   `wallet/include/ct.h`) at the exact line where they become public:
   - signatures and public keys
   - "was the PIN right?", "is this a BIP39 word?", "is the checksum OK?"
   - libsecp's "invalid key" results, which happen with probability ~2⁻¹²⁸
3. **Lengths** of the PIN, the seed phrase and the passphrase are declared public.
   The screen shows one dot per PIN digit, and BIP39 hashes the whole phrase, so
   timing reveals length anyway.
4. A canary (`constant_time_canary`) adds a deliberate secret-dependent branch;
   the test must fail on it.

Covered: ECDSA signing (plain, Bitcoin low-R, anti-exfil), public keys and
addresses, BIP32 and SLIP-10 derivation, Ed25519, HKDF, setting a seed phrase +
passphrase (restore), and keystore setup and unlock with right and wrong PINs.

## What it found and what changed

| Leak | Where | Fix |
|---|---|---|
| Restore: each word was found by **binary search**, whose comparisons depend on which word it is | `bip39_word_index` | compares against all 2048 words, same work every time (~33K byte ops per word) |
| Building the seed bits **branched on each word's index bits** | `bip39_check` | branch-free bit packing |
| Checking whether the seed is the public test seed with `strcmp`, which **stops at the first difference** | `wallet_set_mnemonic` | constant-time compare |
| The remembered passphrase was copied with a **secret-length `memcpy`** (its length leaked) | keystore `pack` / `unpack` | always 64 bytes, masked |
| PIN digit and passphrase character checks **stopped at the first bad character** | `keystore_pin_valid`, `bip39_to_seed` | checked without early exit; only yes/no revealed |

**Accepted and documented:** word *boundaries* (word lengths) in a typed seed
phrase are treated as public. Hiding them would need a much slower parser.
Knowing every word's length leaves each word a few hundred candidates, so a
12-word seed stays above 100 bits.

## Limits

- Valgrind sees the *x86* build. The U585 build uses the same C, so control flow
  and addressing match, but timing on the real chip (flash wait states, its small
  cache) has to be measured on hardware.
- Power analysis (the *values* processed, not just the control flow) needs
  measurement: see the ChipWhisperer notes in the project log.
